<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, useId, watch } from 'vue';
import {
  buildApprovalHelper, deleteDockerImage, listDockerImages, pruneDockerImages, pullDockerImage,
  validateOptionalApprovalUuid, type DockerImageDto,
} from '@/api/workloads';
import {
  createRegistry, deleteRegistry, updateRegistry, validateRegistryName,
  validateRegistrySecret, validateRegistryServerAddress, validateRegistryUsername,
  type ContainerRegistryDto,
} from '@/api/registries';
import type { HostSummaryDto } from '@/api/hosts';
import { useAppStore } from '@/stores/appStore';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import { formatBytes, formatRelativeTime, isAbortError, truncateDigest } from '@/utils/format';
import { MODAL_SELECT_UI, PAGE_SELECT_UI } from '@/utils/selectUi';

const modalSelectUi = { ...MODAL_SELECT_UI };
const pageSelectUi = { ...PAGE_SELECT_UI };
const PUBLIC_REG_SENTINEL = '__public__';
const IMG_ACTION_KIND = { REMOVE: 'remove_image', PRUNE: 'prune_images' } as const;

export type ImagesSubMode = 'registries' | 'images';
type ImageDestructiveAction =
  | { kind: typeof IMG_ACTION_KIND.REMOVE; imageId: string; label: string }
  | { kind: typeof IMG_ACTION_KIND.PRUNE };

const props = withDefaults(
  defineProps<{
    dockerNodes: HostSummaryDto[]; registries: ContainerRegistryDto[];
    registriesLoading: boolean; registriesError: string | null;
    isAdmin: boolean; isOperatorOrHigher: boolean; requireFourEyes?: boolean; workspaceId: string;
  }>(),
  { requireFourEyes: false },
);

const emit = defineEmits<{ 'registries-changed': []; notice: [message: string]; error: [message: string]; 'update:subMode': [mode: ImagesSubMode] }>();

const app = useAppStore();
const uid = useId();
const regTitleId = `reg-title-${uid}`;
const regNameId = `reg-name-${uid}`;
const regAddrId = `reg-addr-${uid}`;
const regUserId = `reg-user-${uid}`;
const regSecId = `reg-sec-${uid}`;
const regTlsId = `reg-tls-${uid}`;
const regClrId = `reg-clr-${uid}`;
const regDelTitleId = `reg-del-t-${uid}`;
const pullTitleId = `pull-t-${uid}`;
const pullImgId = `pull-img-${uid}`;
const pullRegId = `pull-reg-${uid}`;
const imgConfTitleId = `img-cf-t-${uid}`;
const imgForceId = `img-frc-${uid}`;
const imgDangId = `img-dng-${uid}`;

const subMode = ref<ImagesSubMode>('registries');
const selectedNodeId = ref('');
const search = ref('');
const images = ref<DockerImageDto[]>([]);
const imagesTruncated = ref(false);
const imagesTotalCount = ref<number | null>(null);
const imagesLoading = ref(false);
const imagesError = ref<string | null>(null);

const regModalOpen = ref(false);
const editingRegistry = ref<ContainerRegistryDto | null>(null);
const regName = ref('');
const regAddr = ref('');
const regUser = ref('');
const regSecret = ref('');
const revealSecret = ref(false);
const regClearCreds = ref(false);
const regTlsVerify = ref(true);
const regApprovalId = ref('');
const regSubmitting = ref(false);
const regModalError = ref<string | null>(null);

const deletingRegistry = ref<ContainerRegistryDto | null>(null);
const regDeleteApprovalId = ref('');
const regDeleteSubmitting = ref(false);
const regDeleteError = ref<string | null>(null);

const pullModalOpen = ref(false);
const pullImageRef = ref('');
const pullRegistryId = ref(PUBLIC_REG_SENTINEL);
const pullSubmitting = ref(false);
const pullError = ref<string | null>(null);

const pendingImageAction = ref<ImageDestructiveAction | null>(null);
const imgForce = ref(false);
const imgDanglingOnly = ref(true);
const imgApprovalId = ref('');
const imgSubmitting = ref(false);
const imgModalError = ref<string | null>(null);

let controller: AbortController | null = null;
let requestEpoch = 0;
let awaitingStepUp = false;

const asRegistry = (row: Record<string, unknown>): ContainerRegistryDto =>
  row as unknown as ContainerRegistryDto;
const asImage = (row: Record<string, unknown>): DockerImageDto => row as unknown as DockerImageDto;

const registryColumns: TableColumn[] = [
  { key: 'name', label: 'Registry Name' },
  { key: 'server_address', label: 'Server Address', mono: true },
  { key: 'username', label: 'Username', mono: true },
  { key: 'credentials', label: 'Credentials' },
  { key: 'tls_verify', label: 'TLS Policy' },
  { key: 'updated_at', label: 'Updated', mono: true },
  { key: 'actions', label: 'Actions', align: 'right' },
];

const imageColumns: TableColumn[] = [
  { key: 'repo_tags', label: 'Repository Tags' },
  { key: 'id', label: 'Image ID', mono: true },
  { key: 'size_bytes', label: 'Size', align: 'right', mono: true },
  { key: 'created_at', label: 'Created', mono: true },
  { key: 'actions', label: 'Actions', align: 'right' },
];

function pickPreferredNodeId(nodes: HostSummaryDto[]): string {
  const online = nodes.find((n) => n.status === 'online' || n.tunnel_connected);
  return online?.id ?? nodes[0]?.id ?? '';
}

function setSubMode(mode: ImagesSubMode): void {
  subMode.value = mode;
  emit('update:subMode', mode);
}

function wipeTransientSecret(): void {
  regSecret.value = '';
  revealSecret.value = false;
}

const filteredRegistries = computed(() => {
  const q = search.value.trim().toLowerCase();
  return props.registries.filter(
    (r) =>
      !q ||
      r.name.toLowerCase().includes(q) ||
      r.server_address.toLowerCase().includes(q) ||
      (r.username ?? '').toLowerCase().includes(q),
  );
});

const filteredImages = computed(() => {
  const q = search.value.trim().toLowerCase();
  return images.value.filter(
    (img) =>
      !q ||
      img.id.toLowerCase().includes(q) ||
      img.repo_tags.some((t) => t.toLowerCase().includes(q)),
  );
});

const regRequiresPrivilegedGate = computed(() => {
  if (!editingRegistry.value) {
    return !regTlsVerify.value;
  }
  const cur = editingRegistry.value;
  return (
    !regTlsVerify.value ||
    regAddr.value.trim() !== cur.server_address ||
    regUser.value.trim() !== (cur.username ?? '') ||
    regSecret.value.length > 0 ||
    regClearCreds.value
  );
});

const regNameErr = computed(() => validateRegistryName(regName.value));
const regAddrErr = computed(() => validateRegistryServerAddress(regAddr.value, regTlsVerify.value));
const regUserErr = computed(() => validateRegistryUsername(regUser.value));
const regSecretErr = computed(() =>
  regClearCreds.value ? null : validateRegistrySecret(regSecret.value),
);
const regAprErr = computed(() =>
  regRequiresPrivilegedGate.value ? validateOptionalApprovalUuid(regApprovalId.value) : null,
);
const regFormErr = computed(
  () => regNameErr.value ?? regAddrErr.value ?? regUserErr.value ?? regSecretErr.value ?? regAprErr.value,
);

const regDelAprErr = computed(() => validateOptionalApprovalUuid(regDeleteApprovalId.value));
const imgAprErr = computed(() => validateOptionalApprovalUuid(imgApprovalId.value));

const pullImageErr = computed(() => {
  const trimmed = pullImageRef.value.trim();
  if (!trimmed) return 'Image reference is required (e.g. nginx:1.27-alpine).';
  if (trimmed.length > 512) return 'Image reference must be <= 512 characters.';
  return null;
});

const regApprovalTargetId = computed(() =>
  editingRegistry.value ? editingRegistry.value.id : regName.value.trim(),
);

const regApprovalPayload = computed<Record<string, unknown> | null>(() => {
  if (!regRequiresPrivilegedGate.value) return null;
  if (editingRegistry.value) {
    return {
      registry_id: editingRegistry.value.id,
      server_address: regAddr.value.trim(),
      username: regUser.value.trim() || null,
      tls_verify: regTlsVerify.value,
      rotated_secret: !regClearCreds.value && regSecret.value.length > 0,
      cleared_credentials: regClearCreds.value,
    };
  }
  return {
    name: regName.value.trim(),
    server_address: regAddr.value.trim(),
    username: regUser.value.trim() || null,
    tls_verify: false,
  };
});

const regDeleteApprovalPayload = computed<Record<string, unknown> | null>(() =>
  deletingRegistry.value ? { registry_id: deletingRegistry.value.id } : null,
);

const imgConfirmHelper = computed(() => {
  const act = pendingImageAction.value;
  if (!act || !selectedNodeId.value) return null;
  if (act.kind === IMG_ACTION_KIND.REMOVE) {
    return buildApprovalHelper('docker.image.remove', `${selectedNodeId.value}:${act.imageId}`, {
      node_id: selectedNodeId.value,
      image_id: act.imageId,
      force: imgForce.value,
    });
  }
  return buildApprovalHelper('docker.image.prune', selectedNodeId.value, {
    node_id: selectedNodeId.value,
    dangling_only: imgDanglingOnly.value,
  });
});

const imgConfirmPayload = computed<Record<string, unknown> | null>(() =>
  imgConfirmHelper.value ? (JSON.parse(imgConfirmHelper.value.canonical_json) as Record<string, unknown>) : null,
);

function formatImageCreated(epochSecs: number): string {
  if (!Number.isFinite(epochSecs) || epochSecs <= 0) return '--';
  return formatRelativeTime(new Date(epochSecs * 1000).toISOString());
}

async function loadImages(): Promise<void> {
  if (!selectedNodeId.value) {
    images.value = [];
    imagesTruncated.value = false;
    imagesTotalCount.value = null;
    imagesError.value = null;
    imagesLoading.value = false;
    return;
  }
  const nodeId = selectedNodeId.value;
  const ws = props.workspaceId;
  controller?.abort();
  const reqController = new AbortController();
  controller = reqController;
  const epoch = ++requestEpoch;
  imagesLoading.value = true;
  imagesError.value = null;

  try {
    const res = await listDockerImages(nodeId, reqController.signal);
    if (epoch !== requestEpoch || reqController.signal.aborted || props.workspaceId !== ws) return;
    images.value = Array.isArray(res.data?.items) ? res.data.items : [];
    imagesTruncated.value = Boolean(res.data?.truncated);
    imagesTotalCount.value = typeof res.data?.total_count === 'number' ? res.data.total_count : null;
  } catch (err) {
    if (isAbortError(err) || epoch !== requestEpoch || reqController.signal.aborted) return;
    imagesError.value = err instanceof Error ? err.message : 'Failed to load Docker node images.';
  } finally {
    if (epoch === requestEpoch) {
      imagesLoading.value = false;
    }
  }
}

function openCreateRegistry(): void {
  if (!props.isAdmin) return;
  editingRegistry.value = null;
  regName.value = '';
  regAddr.value = '';
  regUser.value = '';
  wipeTransientSecret();
  regClearCreds.value = false;
  regTlsVerify.value = true;
  regApprovalId.value = '';
  regModalError.value = null;
  regModalOpen.value = true;
}

function openEditRegistry(reg: ContainerRegistryDto): void {
  if (!props.isAdmin) return;
  editingRegistry.value = reg;
  regName.value = reg.name;
  regAddr.value = reg.server_address;
  regUser.value = reg.username ?? '';
  wipeTransientSecret();
  regClearCreds.value = false;
  regTlsVerify.value = reg.tls_verify;
  regApprovalId.value = '';
  regModalError.value = null;
  regModalOpen.value = true;
}

function closeRegModal(): void {
  if (regSubmitting.value) return;
  wipeTransientSecret();
  regModalOpen.value = false;
  regModalError.value = null;
}

function openDeleteRegistry(reg: ContainerRegistryDto): void {
  if (!props.isAdmin) return;
  deletingRegistry.value = reg; regDeleteApprovalId.value = ''; regDeleteError.value = null;
}
function closeDeleteRegistry(): void {
  if (regDeleteSubmitting.value) return;
  deletingRegistry.value = null; regDeleteError.value = null;
}
function openPullImage(): void {
  if (!props.isOperatorOrHigher || !selectedNodeId.value) return;
  pullImageRef.value = ''; pullRegistryId.value = PUBLIC_REG_SENTINEL; pullError.value = null; pullModalOpen.value = true;
}
function closePullImage(): void {
  if (pullSubmitting.value) return;
  pullModalOpen.value = false; pullError.value = null;
}
function openImageConfirm(act: ImageDestructiveAction): void {
  pendingImageAction.value = act; imgForce.value = false; imgDanglingOnly.value = true; imgApprovalId.value = ''; imgModalError.value = null;
}
function closeImageConfirm(): void {
  if (imgSubmitting.value) return;
  pendingImageAction.value = null; imgModalError.value = null;
}
const openPrimaryAction = (): void => { if (subMode.value === 'registries') openCreateRegistry(); else openPullImage(); };

async function submitRegistryForm(): Promise<void> {
  if (!props.isAdmin || regFormErr.value || regSubmitting.value) return;
  regSubmitting.value = true;
  regModalError.value = null;
  const cleanApproval =
    regRequiresPrivilegedGate.value && regApprovalId.value.trim()
      ? regApprovalId.value.trim()
      : undefined;

  try {
    let stepUpToken: string | undefined;
    if (regRequiresPrivilegedGate.value) {
      const target = editingRegistry.value ? editingRegistry.value.id : regName.value.trim();
      const action = editingRegistry.value ? 'registry.rotate' : 'registry.create_insecure';
      awaitingStepUp = true;
      try {
        const token = await app.requestStepUp({
          actionSummary: editingRegistry.value
            ? `Update Registry (${editingRegistry.value.name})`
            : `Create Insecure Registry (${regName.value.trim()})`,
          resourceId: target,
          action,
          targetId: target,
        });
        if (!token) {
          regModalError.value = 'Step-up TOTP verification was cancelled.';
          return;
        }
        stepUpToken = token;
      } finally {
        awaitingStepUp = false;
      }
    }

    if (editingRegistry.value) {
      const res = await updateRegistry(
        editingRegistry.value.id,
        {
          name: regName.value.trim(),
          server_address: regAddr.value.trim(),
          username: regUser.value.trim(),
          ...(regClearCreds.value ? { clear_credentials: true } : {}),
          ...(!regClearCreds.value && regSecret.value ? { secret: regSecret.value } : {}),
          tls_verify: regTlsVerify.value,
        },
        stepUpToken,
        cleanApproval,
      );
      emit('notice', `Updated container registry "${res.data.name}".`);
    } else {
      const res = await createRegistry(
        {
          name: regName.value.trim(),
          server_address: regAddr.value.trim(),
          username: regUser.value.trim() || null,
          secret: regSecret.value || null,
          tls_verify: regTlsVerify.value,
        },
        stepUpToken,
        cleanApproval,
      );
      emit('notice', `Created container registry "${res.data.name}".`);
    }
    wipeTransientSecret();
    regModalOpen.value = false;
    emit('registries-changed');
  } catch (err) {
    regModalError.value = err instanceof Error ? err.message : 'Failed to save container registry.';
  } finally {
    wipeTransientSecret();
    regSubmitting.value = false;
  }
}

async function submitDeleteRegistry(): Promise<void> {
  const reg = deletingRegistry.value;
  if (!reg || !props.isAdmin || regDelAprErr.value || regDeleteSubmitting.value) return;
  regDeleteSubmitting.value = true;
  regDeleteError.value = null;
  const cleanApproval = regDeleteApprovalId.value.trim() || undefined;

  try {
    awaitingStepUp = true;
    let token: string | null = null;
    try {
      token = await app.requestStepUp({
        actionSummary: `Delete Container Registry (${reg.name})`,
        resourceId: reg.id,
        action: 'registry.delete',
        targetId: reg.id,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!token) {
      regDeleteError.value = 'Step-up TOTP verification was cancelled.';
      return;
    }
    await deleteRegistry(reg.id, token, cleanApproval);
    emit('notice', `Deleted container registry "${reg.name}".`);
    deletingRegistry.value = null;
    emit('registries-changed');
  } catch (err) {
    regDeleteError.value = err instanceof Error ? err.message : 'Failed to delete container registry.';
  } finally {
    regDeleteSubmitting.value = false;
  }
}

async function submitPullImage(): Promise<void> {
  if (!selectedNodeId.value || pullImageErr.value || pullSubmitting.value) return;
  pullSubmitting.value = true;
  pullError.value = null;
  try {
    const res = await pullDockerImage({
      node_id: selectedNodeId.value,
      image: pullImageRef.value.trim(),
      registry_id: pullRegistryId.value === PUBLIC_REG_SENTINEL ? null : pullRegistryId.value || null,
    });
    pullModalOpen.value = false;
    emit('notice', `Pulled image "${res.data.repo_tags[0] ?? pullImageRef.value.trim()}".`);
    await loadImages();
  } catch (err) {
    pullError.value = err instanceof Error ? err.message : 'Failed to pull Docker image.';
  } finally {
    pullSubmitting.value = false;
  }
}

async function submitImageConfirm(): Promise<void> {
  const act = pendingImageAction.value;
  if (!act || !selectedNodeId.value || !props.isAdmin || imgAprErr.value || imgSubmitting.value) {
    return;
  }
  imgSubmitting.value = true;
  imgModalError.value = null;
  const nodeId = selectedNodeId.value;
  const cleanApproval = imgApprovalId.value.trim() || undefined;

  try {
    awaitingStepUp = true;
    let token: string | null = null;
    try {
      token = await app.requestStepUp(
        act.kind === 'remove_image'
          ? {
              actionSummary: `Remove Docker Image (${act.label})`,
              resourceId: `${nodeId}:${act.imageId}`,
              action: 'image.remove',
              targetId: `${nodeId}:${act.imageId}`,
            }
          : {
              actionSummary: 'Prune Docker Images',
              resourceId: nodeId,
              action: 'image.prune',
              targetId: nodeId,
            },
      );
    } finally {
      awaitingStepUp = false;
    }
    if (!token) {
      imgModalError.value = 'Step-up TOTP verification was cancelled.';
      return;
    }

    if (act.kind === 'remove_image') {
      await deleteDockerImage(act.imageId, {
        nodeId,
        force: imgForce.value,
        stepUpToken: token,
        approvalRequestId: cleanApproval,
      });
      emit('notice', `Removed image "${act.label}".`);
    } else {
      const res = await pruneDockerImages(
        { node_id: nodeId, dangling_only: imgDanglingOnly.value },
        token,
        cleanApproval,
      );
      emit(
        'notice',
        `Pruned ${res.data.removed_count} images (reclaimed ${formatBytes(res.data.reclaimed_bytes)}).`,
      );
    }
    pendingImageAction.value = null;
    await loadImages();
  } catch (err) {
    imgModalError.value = err instanceof Error ? err.message : 'Docker image action failed.';
  } finally {
    imgSubmitting.value = false;
  }
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key !== 'Escape' || app.stepUpPrompt) return;
  if (regModalOpen.value && !regSubmitting.value) { event.preventDefault(); closeRegModal(); }
  else if (deletingRegistry.value && !regDeleteSubmitting.value) { event.preventDefault(); closeDeleteRegistry(); }
  else if (pullModalOpen.value && !pullSubmitting.value) { event.preventDefault(); closePullImage(); }
  else if (pendingImageAction.value && !imgSubmitting.value) { event.preventDefault(); closeImageConfirm(); }
}

watch(
  () => props.dockerNodes,
  (nodes) => {
    if (nodes.length === 0) { selectedNodeId.value = ''; images.value = []; return; }
    if (!nodes.some((n) => n.id === selectedNodeId.value)) selectedNodeId.value = pickPreferredNodeId(nodes);
  },
  { immediate: true },
);
watch(selectedNodeId, () => { void loadImages(); });
watch(
  () => props.workspaceId,
  () => {
    requestEpoch += 1; controller?.abort(); images.value = []; imagesTruncated.value = false; imagesTotalCount.value = null; search.value = ''; imagesError.value = null;
    wipeTransientSecret(); regModalOpen.value = false; deletingRegistry.value = null; pullModalOpen.value = false; pendingImageAction.value = null;
    selectedNodeId.value = pickPreferredNodeId(props.dockerNodes);
    if (awaitingStepUp) { awaitingStepUp = false; app.cancelStepUp(); }
    if (selectedNodeId.value) void loadImages();
  },
);
watch(
  () => Boolean(regModalOpen.value || deletingRegistry.value || pullModalOpen.value || pendingImageAction.value),
  (hasModal) => { if (hasModal) window.addEventListener('keydown', onKeydown); else window.removeEventListener('keydown', onKeydown); },
);
onMounted(() => { if (selectedNodeId.value) void loadImages(); });
onUnmounted(() => {
  requestEpoch += 1; controller?.abort(); wipeTransientSecret(); window.removeEventListener('keydown', onKeydown);
  if (awaitingStepUp) { awaitingStepUp = false; app.cancelStepUp(); }
});
defineExpose({ subMode, selectedNodeId, openPrimaryAction, openCreateRegistry, openPullImage, refreshImages: loadImages });
</script>

<template>
  <div class="tab-stack">
    <FilterToolbar
      v-model:search="search"
      :search-placeholder="
        subMode === 'registries'
          ? 'Search registries, addresses, usernames...'
          : 'Search image tags or digests...'
      "
    >
      <template #filters>
        <div class="segmented-control" role="group" aria-label="Images and registries mode">
          <button
            type="button"
            class="segmented-btn"
            :class="{ 'is-active': subMode === 'registries' }"
            data-testid="img-toggle-registries"
            @click="setSubMode('registries')"
          >
            Container Registries ({{ registries.length }})
          </button>
          <button
            type="button"
            class="segmented-btn"
            :class="{ 'is-active': subMode === 'images' }"
            data-testid="img-toggle-images"
            @click="setSubMode('images')"
          >
            Node Images ({{ images.length }})
          </button>
        </div>

        <USelectMenu
          v-if="subMode === 'images' && dockerNodes.length > 0"
          v-model="selectedNodeId"
          :items="dockerNodes.map((n) => ({ value: n.id, label: `${n.hostname} (${n.tunnel_connected ? 'Online' : 'Offline'})` }))"
          value-key="value"
          label-key="label"
          :search-input="dockerNodes.length > 5"
          size="sm"
          color="neutral"
          variant="outline"
          aria-label="Docker node selector for images"
          data-testid="images-node-select"
          :ui="pageSelectUi"
        />
      </template>

      <template #actions>
        <button
          v-if="subMode === 'images' && isAdmin && selectedNodeId"
          type="button"
          class="btn btn-danger btn-sm"
          data-testid="images-prune-btn"
          :disabled="imagesLoading"
          @click="openImageConfirm({ kind: 'prune_images' })"
        >
          Prune Images
        </button>
      </template>
    </FilterToolbar>

    <!-- Container Registries -->
    <OperationalTable
      v-if="subMode === 'registries'"
      :columns="registryColumns"
      :rows="(filteredRegistries as unknown as Record<string, unknown>[])"
      :loading="registriesLoading"
      :error="registriesError"
      empty-title="No container registries configured"
      empty-description="Add private registry credentials for deployments and pulls."
      @retry="emit('registries-changed')"
    >
      <template #empty>
        <EmptyState icon="lock" title="No container registries configured" description="Add private registry credentials for deployments and pulls.">
          <template v-if="isAdmin" #actions><button type="button" class="btn btn-secondary btn-sm" @click="openCreateRegistry">Add Container Registry</button></template>
        </EmptyState>
      </template>

      <template #cell-name="{ row }">
        <span class="inline-flex items-center gap-2">
          <span class="font-semibold">{{ asRegistry(row).name }}</span>
          <CopyButton :value="asRegistry(row).server_address" size="xs" aria-label="Copy registry address" />
        </span>
      </template>
      <template #cell-username="{ row }">
        {{ asRegistry(row).username ?? '--' }}
      </template>
      <template #cell-credentials="{ row }">
        <span
          class="badge"
          :class="asRegistry(row).has_credentials ? 'badge-agent' : 'badge-neutral'"
        >
          {{ asRegistry(row).has_credentials ? 'Configured' : 'Anonymous' }}
        </span>
      </template>
      <template #cell-tls_verify="{ row }">
        <StatusDot
          :status="asRegistry(row).tls_verify ? 'online' : 'warning'"
          :label="asRegistry(row).tls_verify ? 'TLS Verified' : 'Insecure (TLS Off)'"
        />
      </template>
      <template #cell-updated_at="{ row }">
        {{ formatRelativeTime(asRegistry(row).updated_at) }}
      </template>
      <template #cell-actions="{ row }">
        <div class="row-actions">
          <button v-if="isAdmin" type="button" class="btn btn-secondary btn-xs" :data-testid="`registry-edit-${asRegistry(row).id}`" @click="openEditRegistry(asRegistry(row))">
            Edit / Rotate
          </button>
          <button v-if="isAdmin" type="button" class="btn btn-danger btn-xs" :data-testid="`registry-delete-${asRegistry(row).id}`" @click="openDeleteRegistry(asRegistry(row))">
            Delete
          </button>
        </div>
      </template>

      <template #mobile-card="{ row }">
        <div class="m-head">
          <span class="font-semibold truncate">{{ asRegistry(row).name }}</span>
          <StatusDot :status="asRegistry(row).tls_verify ? 'online' : 'warning'" :label="asRegistry(row).tls_verify ? 'TLS Verified' : 'Insecure'" />
        </div>
        <div class="m-meta font-mono">
          <span>{{ asRegistry(row).server_address }}</span>
          <span>{{ asRegistry(row).has_credentials ? 'Configured' : 'Anonymous' }}</span>
        </div>
        <div v-if="isAdmin" class="row-actions mobile-actions">
          <button type="button" class="btn btn-secondary btn-xs" @click="openEditRegistry(asRegistry(row))">Edit / Rotate</button>
          <button type="button" class="btn btn-danger btn-xs" @click="openDeleteRegistry(asRegistry(row))">Delete</button>
        </div>
      </template>
    </OperationalTable>

    <!-- Node Images -->
    <template v-else>
      <EmptyState v-if="dockerNodes.length === 0" icon="lucide:container" title="No Docker or Swarm Nodes Enrolled" description="Enroll a Docker host in Nodes & Clusters.">
        <template #actions><router-link to="/hosts" class="btn btn-secondary btn-sm">Go to Nodes &amp; Clusters</router-link></template>
      </EmptyState>

      <template v-else>
        <div
          v-if="imagesTruncated"
          class="truncation-notice"
          role="status"
          data-testid="images-truncated-notice"
        >
          <BaseIcon name="info" :size="14" />
          <span>
            Showing {{ images.length }} of {{ imagesTotalCount ?? images.length }} cached images on this node. Narrow search or prune unused images to inspect more.
          </span>
        </div>

        <OperationalTable
          :columns="imageColumns"
        :rows="(filteredImages as unknown as Record<string, unknown>[])"
        :loading="imagesLoading"
        :error="imagesError"
        empty-title="No images cached on node"
        empty-description="Pull an image onto this Docker node."
        @retry="loadImages"
      >
        <template #empty>
          <EmptyState icon="lucide:box" title="No images cached on node" description="Pull an image onto this Docker node.">
            <template v-if="isOperatorOrHigher" #actions><button type="button" class="btn btn-secondary btn-sm" @click="openPullImage">Pull Image</button></template>
          </EmptyState>
        </template>

        <template #cell-repo_tags="{ row }">
          <div class="tag-chips">
            <span v-if="asImage(row).repo_tags.length === 0" class="badge badge-neutral font-mono">&lt;none&gt;</span>
            <span
              v-for="tag in asImage(row).repo_tags"
              :key="tag"
              class="font-mono tag-text"
            >
              {{ tag }}
            </span>
          </div>
        </template>
        <template #cell-id="{ row }">
          <span class="inline-flex items-center gap-2" :title="asImage(row).id">
            <span>{{ truncateDigest(asImage(row).id.replace(/^sha256:/, ''), 12) }}</span>
            <CopyButton :value="asImage(row).id" size="xs" aria-label="Copy image ID" />
          </span>
        </template>
        <template #cell-size_bytes="{ row }">
          {{ formatBytes(asImage(row).size_bytes) }}
        </template>
        <template #cell-created_at="{ row }">
          {{ formatImageCreated(asImage(row).created_at) }}
        </template>
        <template #cell-actions="{ row }">
          <button
            v-if="isAdmin"
            type="button"
            class="btn btn-danger btn-xs"
            data-testid="image-remove-btn"
            @click="openImageConfirm({ kind: 'remove_image', imageId: asImage(row).id, label: asImage(row).repo_tags[0] ?? truncateDigest(asImage(row).id, 16) })"
          >
            Remove
          </button>
        </template>

        <template #mobile-card="{ row }">
          <div class="m-head">
            <span class="font-semibold font-mono truncate">{{ asImage(row).repo_tags[0] ?? '<none>' }}</span>
            <span class="font-mono helper-copy">{{ formatBytes(asImage(row).size_bytes) }}</span>
          </div>
          <div class="m-meta font-mono">
            <span>{{ truncateDigest(asImage(row).id.replace(/^sha256:/, ''), 12) }}</span>
            <span>{{ formatImageCreated(asImage(row).created_at) }}</span>
          </div>
          <div v-if="isAdmin" class="row-actions mobile-actions">
            <button
              type="button"
              class="btn btn-danger btn-xs"
              @click="openImageConfirm({ kind: 'remove_image', imageId: asImage(row).id, label: asImage(row).repo_tags[0] ?? truncateDigest(asImage(row).id, 16) })"
            >
              Remove
            </button>
          </div>
        </template>
        </OperationalTable>
      </template>
    </template>

    <!-- Create / Rotate Registry Modal -->
    <Teleport to="body">
      <div v-if="regModalOpen" class="modal-backdrop" @click.self="closeRegModal">
        <section class="modal-dialog reg-dialog" role="dialog" aria-modal="true" :aria-labelledby="regTitleId">
          <header class="modal-head">
            <h2 :id="regTitleId" class="modal-title">
              {{ editingRegistry ? `Edit Registry · ${editingRegistry.name}` : 'Add Container Registry' }}
            </h2>
            <button type="button" class="btn btn-ghost icon-btn" aria-label="Close modal" :disabled="regSubmitting" @click="closeRegModal">
              <BaseIcon name="x" :size="16" />
            </button>
          </header>

          <div v-if="regModalError" class="alert-banner modal-alert" role="alert">
            <BaseIcon name="alert-circle" :size="16" /><span>{{ regModalError }}</span>
          </div>

          <form class="reg-form" data-testid="registry-form" @submit.prevent="submitRegistryForm">
            <div class="form-grid-2">
              <div class="field-group">
                <label :for="regNameId" class="field-label">Registry Name</label>
                <input :id="regNameId" v-model="regName" data-testid="registry-name-input" type="text" class="input" placeholder="ghcr-prod" required />
                <span v-if="regNameErr" class="field-err">{{ regNameErr }}</span>
              </div>
              <div class="field-group">
                <label :for="regAddrId" class="field-label">Server Address</label>
                <input :id="regAddrId" v-model="regAddr" data-testid="registry-address-input" type="text" class="input font-mono" placeholder="ghcr.io" required />
                <span v-if="regAddrErr" class="field-err">{{ regAddrErr }}</span>
              </div>
            </div>

            <div class="form-grid-2">
              <div class="field-group">
                <label :for="regUserId" class="field-label">Username</label>
                <input :id="regUserId" v-model="regUser" data-testid="registry-username-input" type="text" class="input font-mono" placeholder="ci-robot" />
                <span v-if="regUserErr" class="field-err">{{ regUserErr }}</span>
              </div>
              <div class="field-group">
                <label :for="regSecId" class="field-label">
                  {{ editingRegistry ? 'Rotate Secret / PAT' : 'Secret / PAT' }}
                </label>
                <div class="input-secret-group">
                  <input
                    :id="regSecId"
                    v-model="regSecret"
                    data-testid="registry-secret-input"
                    :type="revealSecret ? 'text' : 'password'"
                    class="input font-mono"
                    autocomplete="off"
                    :disabled="regClearCreds || regSubmitting"
                    placeholder="Never displayed after save"
                  />
                  <button
                    type="button"
                    class="input-secret-btn"
                    :aria-label="revealSecret ? 'Hide secret' : 'Reveal secret'"
                    @click="revealSecret = !revealSecret"
                  >
                    <BaseIcon :name="revealSecret ? 'eye-off' : 'eye'" :size="14" />
                  </button>
                </div>
                <span v-if="regSecretErr" class="field-err">{{ regSecretErr }}</span>
              </div>
            </div>

            <label v-if="editingRegistry && editingRegistry.has_credentials" :for="regClrId" class="check-row">
              <input :id="regClrId" v-model="regClearCreds" type="checkbox" class="ui-switch" :disabled="regSubmitting" />
              <span>Clear stored credentials</span>
            </label>

            <label :for="regTlsId" class="check-row">
              <input :id="regTlsId" v-model="regTlsVerify" data-testid="registry-tls-checkbox" type="checkbox" class="ui-switch" :disabled="regSubmitting" />
              <span>Verify TLS certificates</span>
            </label>

            <div v-if="regRequiresPrivilegedGate" class="warn-banner" role="status">
              <BaseIcon name="shield" :size="15" />
              <span>
                Credential rotation, server changes, or disabling TLS verification requires Admin 30s Step-Up TOTP
                (<code>{{ editingRegistry ? 'registry.rotate' : 'registry.create_insecure' }}</code>).
              </span>
            </div>

            <FourEyesApprovalBar
              v-if="regRequiresPrivilegedGate"
              v-model="regApprovalId"
              action-kind="registry.mutate"
              :target-id="regApprovalTargetId"
              :target-label="editingRegistry?.name || regName.trim() || 'Registry'"
              :payload="regApprovalPayload"
              :mandatory="requireFourEyes"
              input-test-id="registry-approval-id-input"
              :disabled="regSubmitting"
            />

            <div class="modal-actions">
              <button type="button" class="btn btn-secondary" :disabled="regSubmitting" @click="closeRegModal">Cancel</button>
              <button type="submit" class="btn btn-primary" :disabled="regSubmitting || Boolean(regFormErr)">
                <span v-if="regSubmitting" class="spinner" aria-hidden="true" />
                <span>{{ editingRegistry ? 'Save Changes' : 'Save Registry' }}</span>
              </button>
            </div>
          </form>
        </section>
      </div>
    </Teleport>

    <!-- Delete Registry Modal -->
    <Teleport to="body">
      <div v-if="deletingRegistry" class="modal-backdrop" @click.self="closeDeleteRegistry">
        <section class="modal-dialog confirm-dialog" role="dialog" aria-modal="true" :aria-labelledby="regDelTitleId">
          <header class="modal-head">
            <h2 :id="regDelTitleId" class="modal-title">Delete Container Registry</h2>
            <button type="button" class="btn btn-ghost icon-btn" aria-label="Close modal" :disabled="regDeleteSubmitting" @click="closeDeleteRegistry">
              <BaseIcon name="x" :size="16" />
            </button>
          </header>

          <p class="modal-copy">
            Permanently delete <strong class="font-mono">{{ deletingRegistry.name }}</strong>
            (<span class="font-mono">{{ deletingRegistry.server_address }}</span>)? Requires Admin Step-Up TOTP (<code>registry.delete</code>).
          </p>

          <div v-if="regDeleteError" class="alert-banner modal-alert" role="alert">
            <BaseIcon name="alert-circle" :size="16" /><span>{{ regDeleteError }}</span>
          </div>

          <form class="reg-form" data-testid="registry-delete-form" @submit.prevent="submitDeleteRegistry">
            <FourEyesApprovalBar
              v-model="regDeleteApprovalId"
              action-kind="registry.delete"
              :target-id="deletingRegistry.id"
              :target-label="deletingRegistry.name"
              :payload="regDeleteApprovalPayload"
              :mandatory="requireFourEyes"
              input-test-id="registry-delete-approval-id-input"
              :disabled="regDeleteSubmitting"
            />

            <div class="modal-actions">
              <button type="button" class="btn btn-secondary" :disabled="regDeleteSubmitting" @click="closeDeleteRegistry">Cancel</button>
              <button type="submit" class="btn btn-danger" :disabled="regDeleteSubmitting || Boolean(regDelAprErr)">
                <span v-if="regDeleteSubmitting" class="spinner" aria-hidden="true" />
                <span>Delete Registry</span>
              </button>
            </div>
          </form>
        </section>
      </div>
    </Teleport>

    <!-- Pull Image Modal -->
    <Teleport to="body">
      <div v-if="pullModalOpen" class="modal-backdrop" @click.self="closePullImage">
        <section class="modal-dialog confirm-dialog" role="dialog" aria-modal="true" :aria-labelledby="pullTitleId">
          <header class="modal-head">
            <h2 :id="pullTitleId" class="modal-title">Pull Docker Image</h2>
            <button type="button" class="btn btn-ghost icon-btn" aria-label="Close modal" :disabled="pullSubmitting" @click="closePullImage">
              <BaseIcon name="x" :size="16" />
            </button>
          </header>

          <div v-if="pullError" class="alert-banner modal-alert" role="alert">
            <BaseIcon name="alert-circle" :size="16" /><span>{{ pullError }}</span>
          </div>

          <form class="reg-form" data-testid="pull-image-form" @submit.prevent="submitPullImage">
            <div class="field-group">
              <label :for="pullImgId" class="field-label">Image Reference</label>
              <input :id="pullImgId" v-model="pullImageRef" data-testid="pull-image-ref-input" type="text" class="input font-mono" placeholder="nginx:1.27-alpine" required />
              <span v-if="pullImageErr" class="field-err">{{ pullImageErr }}</span>
            </div>

            <div class="field-group">
              <span class="field-label">Private Registry</span>
              <USelectMenu :id="pullRegId" v-model="pullRegistryId" :items="[{ value: PUBLIC_REG_SENTINEL, label: 'None (Public Registry)' }, ...registries.map((r) => ({ value: r.id, label: `${r.name} (${r.server_address})` }))]" value-key="value" label-key="label" :search-input="false" size="sm" color="neutral" variant="outline" data-testid="pull-image-registry-select" aria-label="Private Registry" :ui="modalSelectUi" />
            </div>

            <div class="modal-actions">
              <button type="button" class="btn btn-secondary" :disabled="pullSubmitting" @click="closePullImage">Cancel</button>
              <button type="submit" class="btn btn-primary" :disabled="pullSubmitting || Boolean(pullImageErr)">
                <span v-if="pullSubmitting" class="spinner" aria-hidden="true" />
                <span>Pull Image</span>
              </button>
            </div>
          </form>
        </section>
      </div>
    </Teleport>

    <!-- Remove / Prune Image Modal -->
    <Teleport to="body">
      <div v-if="pendingImageAction" class="modal-backdrop" @click.self="closeImageConfirm">
        <section class="modal-dialog confirm-dialog" role="dialog" aria-modal="true" :aria-labelledby="imgConfTitleId">
          <header class="modal-head">
            <h2 :id="imgConfTitleId" class="modal-title">
              {{ pendingImageAction.kind === 'remove_image' ? `Remove Image · ${pendingImageAction.label}` : 'Prune Docker Images' }}
            </h2>
            <button type="button" class="btn btn-ghost icon-btn" aria-label="Close modal" :disabled="imgSubmitting" @click="closeImageConfirm">
              <BaseIcon name="x" :size="16" />
            </button>
          </header>

          <p class="modal-copy">
            Requires Admin 30s Step-Up TOTP (<code>{{ pendingImageAction.kind === 'remove_image' ? 'image.remove' : 'image.prune' }}</code>) and optional 4-Eyes approval.
          </p>

          <div v-if="imgModalError" class="alert-banner modal-alert" role="alert">
            <BaseIcon name="alert-circle" :size="16" /><span>{{ imgModalError }}</span>
          </div>

          <form class="reg-form" data-testid="image-confirm-form" @submit.prevent="submitImageConfirm">
            <label v-if="pendingImageAction.kind === 'remove_image'" :for="imgForceId" class="check-row">
              <input :id="imgForceId" v-model="imgForce" type="checkbox" class="ui-switch" :disabled="imgSubmitting" />
              <span>Force removal</span>
            </label>
            <label v-else :for="imgDangId" class="check-row">
              <input :id="imgDangId" v-model="imgDanglingOnly" type="checkbox" class="ui-switch" :disabled="imgSubmitting" />
              <span>Dangling images only</span>
            </label>

            <FourEyesApprovalBar
              v-if="imgConfirmHelper"
              v-model="imgApprovalId"
              :action-kind="imgConfirmHelper.action_kind"
              :target-id="imgConfirmHelper.target_id"
              :target-label="pendingImageAction.kind === IMG_ACTION_KIND.REMOVE ? pendingImageAction.label : imgConfirmHelper.target_id"
              :payload="imgConfirmPayload"
              :mandatory="requireFourEyes"
              input-test-id="image-approval-id-input"
              :disabled="imgSubmitting"
            />

            <div class="modal-actions">
              <button type="button" class="btn btn-secondary" :disabled="imgSubmitting" @click="closeImageConfirm">Cancel</button>
              <button type="submit" class="btn btn-danger" :disabled="imgSubmitting || Boolean(imgAprErr)"><span v-if="imgSubmitting" class="spinner" aria-hidden="true" /><span>Confirm</span></button>
            </div>
          </form>
        </section>
      </div>
    </Teleport>
  </div>
</template>

<style scoped>
.tab-stack, .tag-chips, .reg-form { display: flex; flex-direction: column; }
.tab-stack { gap: 16px; }
.tag-chips { gap: 2px; }
.reg-form { margin-top: 16px; gap: 12px; }
.row-actions { display: inline-flex; align-items: center; gap: 8px; justify-content: flex-end; flex-wrap: wrap; }
.mobile-actions { justify-content: flex-start; }
.m-head, .modal-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.m-meta { display: flex; flex-wrap: wrap; gap: 8px 12px; font-size: var(--text-caption); color: var(--text-secondary); }
.tag-text { font-size: var(--text-caption); word-break: break-all; }
.reg-dialog { width: min(600px, 95vw); }
.confirm-dialog { width: min(500px, 95vw); }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.modal-copy { margin-top: 8px; font-size: var(--text-body-sm); color: var(--text-secondary); }
.modal-alert { margin-top: 12px; }
.form-grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.check-row { display: inline-flex; min-height: 24px; align-items: center; gap: 8px; font-size: var(--text-caption); cursor: pointer; }
.warn-banner { display: flex; align-items: flex-start; gap: 8px; padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); font-size: var(--text-caption); }
.truncation-notice { display: flex; align-items: center; gap: 8px; padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--bg-tonal-subtle); border: 1px solid var(--color-border-subtle); color: var(--text-secondary); font-size: var(--text-caption); }
.field-err { font-size: var(--text-caption); color: var(--color-status-offline); }
.helper-copy { font-size: 11px; color: var(--text-muted); word-break: break-all; }
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
@media (max-width: 767.98px) {
  .form-grid-2 { grid-template-columns: minmax(0, 1fr); }
  .check-row { min-height: 44px; }
  .mobile-actions { justify-content: flex-start; }
}
</style>
