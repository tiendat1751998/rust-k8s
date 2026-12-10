<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import {
  COMPOSE_ACTION,
  isComposeYamlStack,
  runComposeStackAction,
  type ComposeActionKind,
} from '@/api/dockerOps';
import {
  buildApprovalHelper,
  deleteDockerStack,
  isStructuredStackSpec,
  normalizeSortedRegistryIds,
  reconcileDockerStack,
  stackHasBindMounts,
  validateOptionalApprovalUuid,
  type DockerStackDto,
} from '@/api/workloads';
import type { HostSummaryDto } from '@/api/hosts';
import type { ContainerRegistryDto } from '@/api/registries';
import { useAppStore } from '@/stores/appStore';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import StackInspectDrawer from '@/components/workloads/StackInspectDrawer.vue';
import {
  capitalizeLabel,
  formatRelativeTime,
  formatUtcTimestamp,
  truncateDigest,
} from '@/utils/format';
import { PAGE_SELECT_UI } from '@/utils/selectUi';

const pageSelectUi = { ...PAGE_SELECT_UI };

const props = withDefaults(
  defineProps<{
    stacks: DockerStackDto[];
    dockerNodes: HostSummaryDto[];
    registries: ContainerRegistryDto[];
    hostNames: Map<string, string>;
    loading: boolean;
    error: string | null;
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
  refresh: [];
  'open-deploy': [];
  'open-compose-studio': [payload?: { stack: DockerStackDto | null; tab?: 'editor' | 'log' }];
  'edit-deploy': [stack: DockerStackDto];
  'stack-updated': [stack: DockerStackDto];
  'stack-deleted': [stackId: string];
  notice: [message: string];
  error: [message: string];
}>();

const STACK_STATE = { RECONCILING: 'reconciling' } as const;

const app = useAppStore();
const uid = useId();
const delTitleId = `stk-del-title-${uid}`;
const delVolId = `stk-del-vol-${uid}`;
const recTitleId = `stk-rec-title-${uid}`;

const search = ref('');
const nodeFilter = ref('all');
const statusFilter = ref('all');
const expandedErrors = ref<Record<string, boolean>>({});
const inspectTarget = ref<DockerStackDto | null>(null);
const busyStackId = ref<string | null>(null);

const deleteTarget = ref<DockerStackDto | null>(null);
const deleteRemoveVolumes = ref(false);
const deleteApprovalId = ref('');
const deleteSubmitting = ref(false);
const deleteModalError = ref<string | null>(null);

const reconcileTarget = ref<DockerStackDto | null>(null);
const reconcileRegistryIds = ref<string[]>([]);
const reconcileApprovalId = ref('');
const reconcileSubmitting = ref(false);
const reconcileModalError = ref<string | null>(null);

let awaitingStepUp = false;

const asStack = (row: Record<string, unknown>): DockerStackDto => row as unknown as DockerStackDto;

const columns: TableColumn[] = [
  { key: 'name', label: 'Stack Name' },
  { key: 'node', label: 'Host Node', mono: true },
  { key: 'status', label: 'Status' },
  { key: 'services', label: 'Services', align: 'right', mono: true },
  { key: 'spec_sha256', label: 'Spec SHA-256', mono: true },
  { key: 'last_reconciled_at', label: 'Reconciled', mono: true },
  { key: 'actions', label: 'Actions', align: 'right' },
];

const filteredStacks = computed(() => {
  const q = search.value.trim().toLowerCase();
  return props.stacks.filter((stk) => {
    if (nodeFilter.value !== 'all' && stk.node_id !== nodeFilter.value) return false;
    if (statusFilter.value !== 'all' && stk.status.toLowerCase() !== statusFilter.value) {
      return false;
    }
    if (!q) return true;
    const nodeName = props.hostNames.get(stk.node_id) ?? stk.node_id;
    const spec = stk.normalized_spec;
    const serviceHaystack = isStructuredStackSpec(spec)
      ? Object.entries(spec.services)
          .map(([svcName, s]) => `${svcName} ${s.image}`)
          .join(' ')
          .toLowerCase()
      : Array.isArray(spec?.services)
        ? spec.services.join(' ').toLowerCase()
        : '';
    return (
      stk.name.toLowerCase().includes(q) ||
      nodeName.toLowerCase().includes(q) ||
      serviceHaystack.includes(q)
    );
  });
});

const deleteApprovalError = computed(() =>
  deleteRemoveVolumes.value ? validateOptionalApprovalUuid(deleteApprovalId.value) : null,
);

const deleteApprovalHelper = computed(() => {
  if (!deleteTarget.value || !deleteRemoveVolumes.value) return null;
  return buildApprovalHelper('docker.stack.remove_volumes', deleteTarget.value.id, {
    stack_id: deleteTarget.value.id,
    remove_volumes: true,
  });
});

const deleteApprovalPayload = computed<Record<string, unknown> | null>(() =>
  deleteApprovalHelper.value ? (JSON.parse(deleteApprovalHelper.value.canonical_json) as Record<string, unknown>) : null,
);

const reconcileApprovalError = computed(() =>
  reconcileTarget.value ? validateOptionalApprovalUuid(reconcileApprovalId.value) : null,
);

const sortedReconcileRegistryIds = computed(() =>
  normalizeSortedRegistryIds(reconcileRegistryIds.value),
);

const reconcileApprovalHelper = computed(() => {
  const stk = reconcileTarget.value;
  if (!stk) return null;
  return buildApprovalHelper('docker.stack.bind_mount', stk.id, {
    stack_id: stk.id,
    spec_sha256: stk.spec_sha256,
    registry_ids: sortedReconcileRegistryIds.value,
  });
});

const reconcileApprovalPayload = computed<Record<string, unknown> | null>(() =>
  reconcileApprovalHelper.value ? (JSON.parse(reconcileApprovalHelper.value.canonical_json) as Record<string, unknown>) : null,
);

function toggleReconcileRegistry(id: string): void {
  if (reconcileRegistryIds.value.includes(id)) {
    reconcileRegistryIds.value = reconcileRegistryIds.value.filter((item) => item !== id);
  } else {
    reconcileRegistryIds.value = [...reconcileRegistryIds.value, id];
  }
}

function toggleErrorDetail(stackId: string): void {
  expandedErrors.value = {
    ...expandedErrors.value,
    [stackId]: !expandedErrors.value[stackId],
  };
}

function stackStatusLabel(status: string): string {
  return capitalizeLabel(status);
}

function stackStatusVariant(status: string): 'auto' | 'warning' {
  return status.trim().toLowerCase() === STACK_STATE.RECONCILING ? 'warning' : 'auto';
}

function openDeleteModal(stk: DockerStackDto): void {
  deleteTarget.value = stk;
  deleteRemoveVolumes.value = false;
  deleteApprovalId.value = '';
  deleteModalError.value = null;
}

function closeDeleteModal(): void {
  if (deleteSubmitting.value) return;
  deleteTarget.value = null;
  deleteModalError.value = null;
}

function openBindReconcileModal(stk: DockerStackDto): void {
  reconcileTarget.value = stk;
  reconcileRegistryIds.value = [];
  reconcileApprovalId.value = '';
  reconcileModalError.value = null;
}

function closeBindReconcileModal(): void {
  if (reconcileSubmitting.value) return;
  reconcileTarget.value = null;
  reconcileRegistryIds.value = [];
  reconcileModalError.value = null;
}

async function handleQuickComposeAction(
  stk: DockerStackDto,
  action: ComposeActionKind,
): Promise<void> {
  if (!props.isOperatorOrHigher || busyStackId.value === stk.id) return;
  busyStackId.value = stk.id;
  try {
    const res = await runComposeStackAction(stk.id, action, {});
    emit(
      'notice',
      `Compose ${action} for "${stk.name}" finished (${res.data.status}, exit ${res.data.exit_code}).`,
    );
    emit('refresh');
  } catch (err) {
    emit('error', err instanceof Error ? err.message : `Compose ${action} failed for "${stk.name}".`);
  } finally {
    busyStackId.value = null;
  }
}

async function handleReconcileClick(stk: DockerStackDto): Promise<void> {
  if (!props.isOperatorOrHigher || busyStackId.value === stk.id) return;
  if (stackHasBindMounts(stk.normalized_spec)) {
    if (!props.isAdmin) {
      emit('error', 'Admin role is required to reconcile stacks with host bind mounts.');
      return;
    }
    openBindReconcileModal(stk);
    return;
  }

  busyStackId.value = stk.id;
  try {
    const res = await reconcileDockerStack(stk.id, { registry_ids: [] });
    emit('stack-updated', res.data.stack);
    emit('notice', `Reconciled Compose stack "${stk.name}" (${capitalizeLabel(res.data.stack.status)}).`);
    emit('refresh');
  } catch (err) {
    emit('error', err instanceof Error ? err.message : `Failed to reconcile stack "${stk.name}".`);
  } finally {
    busyStackId.value = null;
  }
}

async function submitBindReconcile(): Promise<void> {
  const stk = reconcileTarget.value;
  if (!stk || reconcileSubmitting.value || reconcileApprovalError.value) return;
  reconcileSubmitting.value = true;
  reconcileModalError.value = null;
  const cleanApproval = reconcileApprovalId.value.trim() || undefined;
  try {
    awaitingStepUp = true;
    let token: string | null = null;
    try {
      token = await app.requestStepUp({
        actionSummary: `Reconcile Bind-Mount Stack (${stk.name})`,
        resourceId: stk.id,
        action: 'stack.deploy_bind_mounts',
        targetId: stk.id,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!token) {
      reconcileModalError.value = 'Step-up TOTP verification was cancelled.';
      return;
    }
    const res = await reconcileDockerStack(
      stk.id,
      { registry_ids: sortedReconcileRegistryIds.value },
      token,
      cleanApproval,
    );
    emit('stack-updated', res.data.stack);
    emit('notice', `Reconciled Compose stack "${stk.name}".`);
    reconcileTarget.value = null;
    emit('refresh');
  } catch (err) {
    reconcileModalError.value = err instanceof Error ? err.message : 'Failed to reconcile bind-mount stack.';
  } finally {
    reconcileSubmitting.value = false;
  }
}

async function submitDeleteStack(): Promise<void> {
  const stk = deleteTarget.value;
  if (!stk || deleteSubmitting.value || deleteApprovalError.value) return;
  if (deleteRemoveVolumes.value && !props.isAdmin) {
    deleteModalError.value = 'Admin role is required when removing stack volumes.';
    return;
  }

  deleteSubmitting.value = true;
  deleteModalError.value = null;
  const removeVols = deleteRemoveVolumes.value;
  const cleanApproval = removeVols && deleteApprovalId.value.trim()
    ? deleteApprovalId.value.trim()
    : undefined;

  try {
    let stepUpToken: string | undefined;
    if (removeVols) {
      awaitingStepUp = true;
      try {
        const token = await app.requestStepUp({
          actionSummary: `Delete Stack & Volumes (${stk.name})`,
          resourceId: stk.id,
          action: 'stack.remove_volumes',
          targetId: stk.id,
        });
        if (!token) {
          deleteModalError.value = 'Step-up TOTP verification was cancelled.';
          return;
        }
        stepUpToken = token;
      } finally {
        awaitingStepUp = false;
      }
    }

    const res = await deleteDockerStack(stk.id, removeVols, stepUpToken, cleanApproval);
    emit(
      'notice',
      `Removed stack "${res.data.stack_name}" (${res.data.removed_containers} containers, ${res.data.removed_networks} networks, ${res.data.removed_volumes} volumes).`,
    );
    deleteTarget.value = null;
    if (inspectTarget.value?.id === stk.id) {
      inspectTarget.value = null;
    }
    emit('refresh');
  } catch (err) {
    deleteModalError.value = err instanceof Error ? err.message : `Failed to delete stack "${stk.name}".`;
  } finally {
    deleteSubmitting.value = false;
  }
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key !== 'Escape' || app.stepUpPrompt) return;
  if (deleteTarget.value && !deleteSubmitting.value) {
    event.preventDefault();
    closeDeleteModal();
  } else if (reconcileTarget.value && !reconcileSubmitting.value) {
    event.preventDefault();
    closeBindReconcileModal();
  }
}

watch(
  () => Boolean(deleteTarget.value || reconcileTarget.value),
  (hasModal) => {
    if (hasModal) {
      window.addEventListener('keydown', onKeydown);
    } else {
      window.removeEventListener('keydown', onKeydown);
    }
  },
);

watch(
  () => props.workspaceId,
  () => {
    search.value = '';
    nodeFilter.value = 'all';
    statusFilter.value = 'all';
    expandedErrors.value = {};
    inspectTarget.value = null;
    deleteTarget.value = null;
    reconcileTarget.value = null;
    reconcileRegistryIds.value = [];
    busyStackId.value = null;
    if (awaitingStepUp) {
      awaitingStepUp = false;
      app.cancelStepUp();
    }
  },
);

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown);
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
});
</script>

<template>
  <div class="tab-stack">
    <FilterToolbar
      v-model:search="search"
      search-placeholder="Search Compose stacks, images, nodes..."
    >
      <template #filters>
        <USelectMenu
          v-model="nodeFilter"
          :items="[{ value: 'all', label: 'All Docker Nodes' }, ...dockerNodes.map((n) => ({ value: n.id, label: n.hostname }))]"
          value-key="value"
          label-key="label"
          :search-input="dockerNodes.length > 5"
          size="sm"
          color="neutral"
          variant="outline"
          aria-label="Filter stacks by Docker node"
          data-testid="stacks-node-filter"
          :ui="pageSelectUi"
        />

        <USelectMenu
          v-model="statusFilter"
          :items="[
            { value: 'all', label: 'All Statuses' },
            { value: 'running', label: 'Running' },
            { value: 'reconciling', label: 'Reconciling' },
            { value: 'degraded', label: 'Degraded' },
            { value: 'failed', label: 'Failed' },
            { value: 'pending', label: 'Pending' },
            { value: 'stopped', label: 'Stopped' },
          ]"
          value-key="value"
          label-key="label"
          :search-input="false"
          size="sm"
          color="neutral"
          variant="outline"
          aria-label="Filter stacks by status"
          data-testid="stacks-status-filter"
          :ui="pageSelectUi"
        />
      </template>
    </FilterToolbar>

    <OperationalTable
      :columns="columns"
      :rows="(filteredStacks as unknown as Record<string, unknown>[])"
      :loading="loading"
      :error="error"
      empty-title="No Docker Compose stacks"
      empty-description="Deploy a Compose stack onto a Docker node."
      @retry="emit('refresh')"
    >
      <template #empty>
        <EmptyState
          icon="layers"
          title="No Docker Compose stacks"
          description="Deploy a Compose stack onto a Docker node."
        >
          <template #actions>
            <template v-if="isOperatorOrHigher && dockerNodes.length > 0">
              <button
                type="button"
                class="btn btn-secondary btn-sm"
                data-testid="stacks-empty-compose-btn"
                @click="emit('open-compose-studio', { stack: null, tab: 'editor' })"
              >
                New Compose Stack
              </button>
              <button
                type="button"
                class="btn btn-ghost btn-sm"
                @click="emit('open-deploy')"
              >
                Deploy Legacy Stack
              </button>
            </template>
            <router-link v-else to="/hosts" class="btn btn-secondary btn-sm">
              Go to Nodes &amp; Clusters
            </router-link>
          </template>
        </EmptyState>
      </template>

      <template #cell-name="{ row }">
        <div class="stk-name-cell">
          <div class="stk-name-top">
            <span class="font-semibold">{{ asStack(row).name }}</span>
            <span
              class="badge font-mono"
              :class="isComposeYamlStack(asStack(row)) ? 'badge-sky' : 'badge-neutral'"
            >
              {{ isComposeYamlStack(asStack(row)) ? 'Compose YAML' : 'Structured' }}
            </span>
            <span v-if="asStack(row).has_env" class="badge badge-teal font-mono">
              .env ({{ asStack(row).env_keys?.length ?? 0 }})
            </span>
            <span v-if="stackHasBindMounts(asStack(row).normalized_spec)" class="badge badge-amber">
              Bind Mounts
            </span>
          </div>
          <div v-if="asStack(row).last_error" class="err-inline-wrap">
            <button
              type="button"
              class="btn btn-ghost btn-xs err-toggle-btn"
              data-testid="stack-error-toggle"
              @click="toggleErrorDetail(asStack(row).id)"
            >
              {{ expandedErrors[asStack(row).id] ? 'Hide Error' : 'Error Detail' }}
            </button>
            <p v-if="expandedErrors[asStack(row).id]" class="err-detail-box font-mono">
              {{ asStack(row).last_error }}
            </p>
          </div>
        </div>
      </template>

      <template #cell-node="{ row }">
        {{ hostNames.get(asStack(row).node_id) ?? asStack(row).node_id.slice(0, 8) }}
      </template>

      <template #cell-status="{ row }">
        <StatusDot
          :status="asStack(row).status"
          :label="stackStatusLabel(asStack(row).status)"
          :variant="stackStatusVariant(asStack(row).status)"
        />
      </template>

      <template #cell-services="{ row }">
        {{ asStack(row).services_count }}
      </template>

      <template #cell-spec_sha256="{ row }">
        <span class="inline-flex items-center gap-2" :title="asStack(row).spec_sha256">
          <span>{{ truncateDigest(asStack(row).spec_sha256, 12) }}</span>
          <CopyButton :value="asStack(row).spec_sha256" size="xs" aria-label="Copy Spec SHA-256" />
        </span>
      </template>

      <template #cell-last_reconciled_at="{ row }">
        <span :title="formatUtcTimestamp(asStack(row).last_reconciled_at)">
          {{ formatRelativeTime(asStack(row).last_reconciled_at) }}
        </span>
      </template>

      <template #cell-actions="{ row }">
        <div class="row-actions">
          <template v-if="isComposeYamlStack(asStack(row))">
            <button
              v-if="isOperatorOrHigher"
              type="button"
              class="btn btn-secondary btn-xs"
              data-testid="stack-compose-studio-btn"
              @click="emit('open-compose-studio', { stack: asStack(row), tab: 'editor' })"
            >
              Compose Studio
            </button>
            <button
              type="button"
              class="btn btn-secondary btn-xs"
              data-testid="stack-deploy-log-btn"
              @click="emit('open-compose-studio', { stack: asStack(row), tab: 'log' })"
            >
              Deploy Log
            </button>
            <button
              v-if="isOperatorOrHigher"
              type="button"
              class="btn btn-ghost btn-xs"
              data-testid="stack-compose-pull-btn"
              :disabled="busyStackId === asStack(row).id || asStack(row).status === STACK_STATE.RECONCILING"
              @click="handleQuickComposeAction(asStack(row), COMPOSE_ACTION.PULL)"
            >
              Pull
            </button>
            <button
              v-if="isOperatorOrHigher"
              type="button"
              class="btn btn-ghost btn-xs"
              data-testid="stack-compose-up-btn"
              :disabled="busyStackId === asStack(row).id || asStack(row).status === STACK_STATE.RECONCILING"
              @click="handleQuickComposeAction(asStack(row), COMPOSE_ACTION.UP)"
            >
              Up
            </button>
            <button
              v-if="isOperatorOrHigher"
              type="button"
              class="btn btn-ghost btn-xs"
              data-testid="stack-compose-down-btn"
              :disabled="busyStackId === asStack(row).id || asStack(row).status === STACK_STATE.RECONCILING"
              @click="handleQuickComposeAction(asStack(row), COMPOSE_ACTION.DOWN)"
            >
              Down
            </button>
          </template>
          <template v-else>
            <button
              type="button"
              class="btn btn-secondary btn-xs"
              data-testid="stack-inspect-btn"
              @click="inspectTarget = asStack(row)"
            >
              Inspect
            </button>
            <button
              v-if="isOperatorOrHigher"
              type="button"
              class="btn btn-secondary btn-xs"
              data-testid="stack-edit-btn"
              @click="emit('edit-deploy', asStack(row))"
            >
              Edit
            </button>
            <button
              v-if="isOperatorOrHigher"
              type="button"
              class="btn btn-secondary btn-xs"
              data-testid="stack-reconcile-btn"
              :disabled="busyStackId === asStack(row).id || asStack(row).status === STACK_STATE.RECONCILING"
              @click="handleReconcileClick(asStack(row))"
            >
              Reconcile
            </button>
          </template>
          <button
            v-if="isOperatorOrHigher"
            type="button"
            class="btn btn-danger btn-xs"
            data-testid="stack-delete-btn"
            :disabled="busyStackId === asStack(row).id || asStack(row).status === STACK_STATE.RECONCILING"
            @click="openDeleteModal(asStack(row))"
          >
            Delete
          </button>
        </div>
      </template>

      <template #mobile-card="{ row }">
        <div class="m-head">
          <span class="font-semibold truncate">{{ asStack(row).name }}</span>
          <StatusDot
            :status="asStack(row).status"
            :label="stackStatusLabel(asStack(row).status)"
            :variant="stackStatusVariant(asStack(row).status)"
          />
        </div>
        <div class="m-meta font-mono">
          <span>{{ hostNames.get(asStack(row).node_id) ?? asStack(row).node_id.slice(0, 8) }}</span>
          <span>{{ asStack(row).services_count }} svc</span>
          <span>{{ truncateDigest(asStack(row).spec_sha256, 10) }}</span>
        </div>
        <div v-if="asStack(row).last_error" class="err-inline-wrap">
          <button
            type="button"
            class="btn btn-ghost btn-xs err-toggle-btn"
            @click="toggleErrorDetail(asStack(row).id)"
          >
            {{ expandedErrors[asStack(row).id] ? 'Hide Error' : 'Error Detail' }}
          </button>
          <p v-if="expandedErrors[asStack(row).id]" class="err-detail-box font-mono">
            {{ asStack(row).last_error }}
          </p>
        </div>
        <div class="row-actions mobile-actions">
          <template v-if="isComposeYamlStack(asStack(row))">
            <button v-if="isOperatorOrHigher" type="button" class="btn btn-secondary btn-xs" @click="emit('open-compose-studio', { stack: asStack(row), tab: 'editor' })">Studio</button>
            <button type="button" class="btn btn-secondary btn-xs" @click="emit('open-compose-studio', { stack: asStack(row), tab: 'log' })">Deploy Log</button>
            <button v-if="isOperatorOrHigher" type="button" class="btn btn-ghost btn-xs" :disabled="busyStackId === asStack(row).id || asStack(row).status === STACK_STATE.RECONCILING" @click="handleQuickComposeAction(asStack(row), COMPOSE_ACTION.UP)">Up</button>
          </template>
          <template v-else>
            <button type="button" class="btn btn-secondary btn-xs" @click="inspectTarget = asStack(row)">Inspect</button>
            <button v-if="isOperatorOrHigher" type="button" class="btn btn-secondary btn-xs" @click="emit('edit-deploy', asStack(row))">Edit</button>
            <button
              v-if="isOperatorOrHigher"
              type="button"
              class="btn btn-secondary btn-xs"
              :disabled="busyStackId === asStack(row).id || asStack(row).status === STACK_STATE.RECONCILING"
              @click="handleReconcileClick(asStack(row))"
            >
              Reconcile
            </button>
          </template>
          <button
            v-if="isOperatorOrHigher"
            type="button"
            class="btn btn-danger btn-xs"
            :disabled="busyStackId === asStack(row).id || asStack(row).status === STACK_STATE.RECONCILING"
            @click="openDeleteModal(asStack(row))"
          >
            Delete
          </button>
        </div>
      </template>
    </OperationalTable>

    <StackInspectDrawer
      :open="Boolean(inspectTarget)"
      :stack="inspectTarget"
      :host-names="hostNames"
      @close="inspectTarget = null"
      @updated="inspectTarget = $event; emit('stack-updated', $event)"
    />

    <Teleport to="body">
      <div v-if="deleteTarget" class="modal-backdrop" @click.self="closeDeleteModal">
        <section
          class="modal-dialog confirm-dialog"
          role="dialog"
          aria-modal="true"
          :aria-labelledby="delTitleId"
        >
          <header class="modal-head">
            <h2 :id="delTitleId" class="modal-title">Delete Compose Stack</h2>
            <button
              type="button"
              class="btn btn-ghost icon-btn"
              aria-label="Close modal"
              :disabled="deleteSubmitting"
              @click="closeDeleteModal"
            >
              <BaseIcon name="x" :size="16" />
            </button>
          </header>

          <p class="modal-copy">
            Remove stack <strong class="font-mono">{{ deleteTarget.name }}</strong> and stop its managed containers and networks on
            <span class="font-mono">{{ hostNames.get(deleteTarget.node_id) ?? deleteTarget.node_id.slice(0, 8) }}</span>.
          </p>

          <div v-if="deleteModalError" class="alert-banner modal-alert" role="alert">
            <BaseIcon name="alert-circle" :size="16" />
            <span>{{ deleteModalError }}</span>
          </div>

          <form class="confirm-form" data-testid="stack-delete-form" @submit.prevent="submitDeleteStack">
            <label :for="delVolId" class="check-row">
              <input
                :id="delVolId"
                v-model="deleteRemoveVolumes"
                type="checkbox"
                class="ui-switch"
                data-testid="stack-delete-volumes-checkbox"
                :disabled="deleteSubmitting"
              />
              <span>Also remove named Docker volumes</span>
            </label>

            <div v-if="deleteRemoveVolumes" class="warn-banner" role="status">
              <BaseIcon name="shield" :size="15" />
              <span>
                Removing stack volumes triggers <code>stack.remove_volumes</code> Step-Up TOTP
                and optional 4-Eyes <code>X-Approval-Request-Id</code> (<code>docker.stack.remove_volumes</code>).
              </span>
            </div>

            <FourEyesApprovalBar
              v-if="deleteRemoveVolumes && deleteApprovalHelper"
              v-model="deleteApprovalId"
              :action-kind="deleteApprovalHelper.action_kind"
              :target-id="deleteApprovalHelper.target_id"
              :target-label="deleteTarget.name"
              :payload="deleteApprovalPayload"
              :mandatory="requireFourEyes"
              input-test-id="stack-delete-approval-id-input"
              :disabled="deleteSubmitting"
            />

            <div class="modal-actions">
              <button
                type="button"
                class="btn btn-secondary"
                :disabled="deleteSubmitting"
                @click="closeDeleteModal"
              >
                Cancel
              </button>
              <button
                type="submit"
                class="btn btn-danger"
                data-testid="stack-delete-confirm-btn"
                :disabled="deleteSubmitting || Boolean(deleteApprovalError) || (deleteRemoveVolumes && !isAdmin)"
              >
                <span v-if="deleteSubmitting" class="spinner" aria-hidden="true" />
                <span>{{ deleteRemoveVolumes ? 'Delete Stack & Volumes' : 'Delete Stack' }}</span>
              </button>
            </div>
          </form>
        </section>
      </div>
    </Teleport>

    <Teleport to="body">
      <div v-if="reconcileTarget" class="modal-backdrop" @click.self="closeBindReconcileModal">
        <section
          class="modal-dialog confirm-dialog"
          role="dialog"
          aria-modal="true"
          :aria-labelledby="recTitleId"
        >
          <header class="modal-head">
            <h2 :id="recTitleId" class="modal-title">Authorize Bind-Mount Reconcile</h2>
            <button
              type="button"
              class="btn btn-ghost icon-btn"
              aria-label="Close modal"
              :disabled="reconcileSubmitting"
              @click="closeBindReconcileModal"
            >
              <BaseIcon name="x" :size="16" />
            </button>
          </header>

          <p class="modal-copy">
            Stack <strong class="font-mono">{{ reconcileTarget.name }}</strong> declares host bind mounts.
            Reconciling requires Admin 30s Step-Up TOTP (<code>stack.deploy_bind_mounts</code>).
          </p>

          <div v-if="reconcileModalError" class="alert-banner modal-alert" role="alert">
            <BaseIcon name="alert-circle" :size="16" />
            <span>{{ reconcileModalError }}</span>
          </div>

          <form class="confirm-form" data-testid="stack-bind-reconcile-form" @submit.prevent="submitBindReconcile">
            <div class="field-group">
              <span class="field-label">Private Container Registries</span>
              <p v-if="registries.length === 0" class="helper-copy">Public registries only.</p>
              <div v-else class="reg-checklist">
                <label v-for="reg in registries" :key="reg.id" class="reg-check-item">
                  <input
                    type="checkbox"
                    class="ui-switch"
                    :data-testid="`reconcile-registry-${reg.id}`"
                    :checked="reconcileRegistryIds.includes(reg.id)"
                    :disabled="reconcileSubmitting"
                    @change="toggleReconcileRegistry(reg.id)"
                  />
                  <span class="font-semibold">{{ reg.name }}</span>
                  <span class="font-mono helper-copy">{{ reg.server_address }}</span>
                  <span v-if="!reg.tls_verify" class="badge badge-amber">TLS Off</span>
                </label>
              </div>
            </div>

            <FourEyesApprovalBar
              v-if="reconcileApprovalHelper"
              v-model="reconcileApprovalId"
              :action-kind="reconcileApprovalHelper.action_kind"
              :target-id="reconcileApprovalHelper.target_id"
              :target-label="reconcileTarget.name"
              :payload="reconcileApprovalPayload"
              :mandatory="requireFourEyes"
              input-test-id="reconcile-approval-id-input"
              toggle-helper-test-id="toggle-reconcile-approval-helper-btn"
              helper-test-id="reconcile-approval-helper"
              :disabled="reconcileSubmitting"
            />

            <div class="modal-actions">
              <button
                type="button"
                class="btn btn-secondary"
                :disabled="reconcileSubmitting"
                @click="closeBindReconcileModal"
              >
                Cancel
              </button>
              <button
                type="submit"
                class="btn btn-primary"
                data-testid="stack-bind-reconcile-submit-btn"
                :disabled="reconcileSubmitting || Boolean(reconcileApprovalError)"
              >
                <span v-if="reconcileSubmitting" class="spinner" aria-hidden="true" />
                <span>Verify &amp; Reconcile</span>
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
.filter-sel { width: auto; min-width: 145px; }
.stk-name-cell { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.stk-name-top { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.err-inline-wrap { display: flex; flex-direction: column; align-items: flex-start; gap: 4px; }
.err-toggle-btn { color: var(--color-status-offline); padding-left: 0; }
.err-detail-box {
  margin: 0;
  padding: 8px;
  max-width: 360px;
  border-radius: var(--rounded-sm);
  background-color: var(--color-status-offline-bg);
  border: 1px solid var(--color-status-offline-border);
  color: var(--color-status-offline);
  font-size: 11px;
  white-space: pre-wrap;
  word-break: break-word;
}
.row-actions { display: inline-flex; align-items: center; gap: 8px; justify-content: flex-end; flex-wrap: wrap; }
.mobile-actions { justify-content: flex-start; }
.m-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.m-meta { display: flex; flex-wrap: wrap; gap: 8px 12px; font-size: var(--text-caption); color: var(--text-secondary); }
.confirm-dialog { width: min(500px, 95vw); }
.modal-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.modal-copy { margin-top: 8px; font-size: var(--text-body-sm); color: var(--text-secondary); }
.modal-alert { margin-top: 12px; }
.confirm-form { margin-top: 16px; display: flex; flex-direction: column; gap: 12px; }
.check-row { display: inline-flex; min-height: 24px; align-items: flex-start; gap: 8px; font-size: var(--text-caption); cursor: pointer; }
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
.field-err { font-size: var(--text-caption); color: var(--color-status-offline); }
.helper-copy { font-size: 11px; color: var(--text-muted); word-break: break-all; }
.reg-checklist {
  max-height: 110px;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 8px 12px;
  border-radius: var(--rounded-md);
  background-color: var(--bg-surface);
  border: 1px solid var(--color-border-subtle);
}
.reg-check-item { display: flex; min-height: 24px; align-items: center; gap: 8px; flex-wrap: wrap; font-size: var(--text-caption); cursor: pointer; }
.helper-wrap { display: flex; flex-direction: column; align-items: flex-start; gap: 8px; }
.helper-payload {
  width: 100%;
  padding: 8px 12px;
  border-radius: var(--rounded-sm);
  background-color: var(--bg-terminal);
  border: 1px solid var(--color-border-subtle);
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.helper-row { display: flex; flex-wrap: wrap; gap: 12px; font-size: 11px; color: var(--text-secondary); }
.helper-json { margin: 0; font-size: 11px; white-space: pre-wrap; word-break: break-all; }
.helper-actions { display: flex; gap: 8px; flex-wrap: wrap; }
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
@media (max-width: 767.98px) {
  .check-row,
  .reg-check-item { min-height: 44px; align-items: center; }
  .mobile-actions { justify-content: flex-start; }
}
</style>
