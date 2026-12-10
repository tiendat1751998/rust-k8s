<script setup lang="ts">
import { computed, onBeforeUnmount, onUnmounted, ref, useId, watch } from 'vue';
import {
  isFourEyesApprovalRequiredError,
  validateOptionalApprovalUuid,
} from '@/api/approvals';
import {
  ACTION_DOCKER_CONTAINER_BIND_MOUNT,
  DOCKER_MOUNT_KIND,
  DOCKER_PORT_PROTOCOL,
  DOCKER_PULL_POLICY,
  DOCKER_RESTART_POLICY,
  MAX_CONTAINER_ENV_VARS,
  MAX_CONTAINER_MOUNTS,
  MAX_CONTAINER_PORTS,
  MAX_CONTAINER_RETRIES_ON_FAILURE,
  buildCreateContainerBindApprovalPayload,
  createDockerContainer,
  type ContainerEnvSecretInput,
  type ContainerMountSpec,
  type ContainerPortBinding,
  type CreateContainerRequest,
  type CreateContainerResult,
  type DockerMountKind,
  type DockerPortProtocol,
  type DockerPullPolicy,
  type DockerRestartPolicy,
} from '@/api/dockerOps';
import type { HostSummaryDto } from '@/api/hosts';
import type { ContainerRegistryDto } from '@/api/registries';
import { validateDockerResourceName } from '@/api/workloads';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import { isAbortError } from '@/utils/format';

interface EnvRow {
  id: number;
  key: string;
  value: string;
  revealed: boolean;
}

interface PortRow {
  id: number;
  hostIp: string;
  hostPort: string;
  containerPort: string;
  protocol: DockerPortProtocol;
}

interface MountRow {
  id: number;
  kind: DockerMountKind;
  source: string;
  target: string;
  readOnly: boolean;
}

interface LabelRow {
  id: number;
  key: string;
  value: string;
}

const NODE_STATE = { ONLINE: 'online' } as const;
const FORBIDDEN_NET = { HOST: 'host', HOST_PREFIX: 'host:', CONTAINER_PREFIX: 'container:' } as const;

const props = withDefaults(
  defineProps<{
    open: boolean;
    dockerNodes: HostSummaryDto[];
    registries: ContainerRegistryDto[];
    requireFourEyes?: boolean;
  }>(),
  { requireFourEyes: false },
);

const emit = defineEmits<{
  close: [];
  created: [result: CreateContainerResult];
}>();

const app = useAppStore();
const auth = useAuthStore();
const uid = useId();
const titleId = `create-ctr-title-${uid}`;
const nodeIdAttr = `create-ctr-node-${uid}`;
const nameIdAttr = `create-ctr-name-${uid}`;
const imageIdAttr = `create-ctr-image-${uid}`;
const pullIdAttr = `create-ctr-pull-${uid}`;
const regIdAttr = `create-ctr-reg-${uid}`;
const restartIdAttr = `create-ctr-restart-${uid}`;
const retriesIdAttr = `create-ctr-retries-${uid}`;
const netIdAttr = `create-ctr-net-${uid}`;
const startIdAttr = `create-ctr-start-${uid}`;
const cmdIdAttr = `create-ctr-cmd-${uid}`;
const epIdAttr = `create-ctr-ep-${uid}`;
const wdIdAttr = `create-ctr-wd-${uid}`;
const hostIdAttr = `create-ctr-host-${uid}`;
const memIdAttr = `create-ctr-mem-${uid}`;
const cpuIdAttr = `create-ctr-cpu-${uid}`;

let nextRowId = 1;
let controller: AbortController | null = null;
let awaitingStepUp = false;

const targetNodeId = ref('');
const containerName = ref('');
const imageRef = ref('');
const pullPolicy = ref<DockerPullPolicy>(DOCKER_PULL_POLICY.MISSING);
const registryId = ref('');
const restartPolicy = ref<DockerRestartPolicy>(DOCKER_RESTART_POLICY.UNLESS_STOPPED);
const restartMaxRetries = ref('3');
const networkName = ref('bridge');
const startImmediately = ref(true);

const envRows = ref<EnvRow[]>([]);
const portRows = ref<PortRow[]>([]);
const mountRows = ref<MountRow[]>([]);
const labelRows = ref<LabelRow[]>([]);

const cmdRaw = ref('');
const entrypointRaw = ref('');
const workingDir = ref('');
const hostname = ref('');
const memoryLimitMb = ref('');
const cpusLimit = ref('');

const approvalRequestId = ref('');
const serverRequiresFourEyes = ref(false);
const submitting = ref(false);
const errorMessage = ref<string | null>(null);

function pickDefaultNodeId(nodes: HostSummaryDto[]): string {
  const online = nodes.find((n) => n.status === NODE_STATE.ONLINE || n.tunnel_connected);
  return online?.id ?? nodes[0]?.id ?? '';
}

function resetForm(): void {
  targetNodeId.value = pickDefaultNodeId(props.dockerNodes);
  containerName.value = '';
  imageRef.value = '';
  pullPolicy.value = DOCKER_PULL_POLICY.MISSING;
  registryId.value = '';
  restartPolicy.value = DOCKER_RESTART_POLICY.UNLESS_STOPPED;
  restartMaxRetries.value = '3';
  networkName.value = 'bridge';
  startImmediately.value = true;
  envRows.value = [];
  portRows.value = [];
  mountRows.value = [];
  labelRows.value = [];
  cmdRaw.value = '';
  entrypointRaw.value = '';
  workingDir.value = '';
  hostname.value = '';
  memoryLimitMb.value = '';
  cpusLimit.value = '';
  approvalRequestId.value = '';
  serverRequiresFourEyes.value = false;
  errorMessage.value = null;
}

function addEnvRow(): void {
  if (envRows.value.length >= MAX_CONTAINER_ENV_VARS) return;
  envRows.value = [...envRows.value, { id: nextRowId++, key: '', value: '', revealed: false }];
}

function removeEnvRow(id: number): void {
  envRows.value = envRows.value.filter((r) => r.id !== id);
}

function addPortRow(): void {
  if (portRows.value.length >= MAX_CONTAINER_PORTS) return;
  portRows.value = [
    ...portRows.value,
    { id: nextRowId++, hostIp: '', hostPort: '', containerPort: '', protocol: DOCKER_PORT_PROTOCOL.TCP },
  ];
}

function removePortRow(id: number): void {
  portRows.value = portRows.value.filter((r) => r.id !== id);
}

function addMountRow(): void {
  if (mountRows.value.length >= MAX_CONTAINER_MOUNTS) return;
  mountRows.value = [
    ...mountRows.value,
    { id: nextRowId++, kind: DOCKER_MOUNT_KIND.VOLUME, source: '', target: '', readOnly: false },
  ];
}

function removeMountRow(id: number): void {
  mountRows.value = mountRows.value.filter((r) => r.id !== id);
}

function addLabelRow(): void {
  labelRows.value = [...labelRows.value, { id: nextRowId++, key: '', value: '' }];
}

function removeLabelRow(id: number): void {
  labelRows.value = labelRows.value.filter((r) => r.id !== id);
}

function splitArgs(raw: string): string[] {
  return raw
    .trim()
    .split(/\s+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

const hasBindMounts = computed(() =>
  mountRows.value.some((m) => m.kind === DOCKER_MOUNT_KIND.BIND),
);

const showFourEyes = computed(
  () => hasBindMounts.value && (props.requireFourEyes || serverRequiresFourEyes.value),
);

const nameError = computed(() => {
  if (!containerName.value.trim()) return 'Container name is required.';
  return validateDockerResourceName(containerName.value, 'Container name');
});

const networkError = computed(() => {
  const net = networkName.value.trim().toLowerCase();
  if (!net) return null;
  if (
    net === FORBIDDEN_NET.HOST ||
    net.startsWith(FORBIDDEN_NET.HOST_PREFIX) ||
    net.startsWith(FORBIDDEN_NET.CONTAINER_PREFIX)
  ) {
    return 'Host and container namespace sharing networks are forbidden.';
  }
  return null;
});

function buildRequestOrError(): { req: CreateContainerRequest | null; error: string | null } {
  if (!targetNodeId.value) return { req: null, error: 'Select a target Docker host.' };
  if (nameError.value) return { req: null, error: nameError.value };
  if (!imageRef.value.trim()) return { req: null, error: 'Container image is required.' };
  if (networkError.value) return { req: null, error: networkError.value };
  if (hasBindMounts.value && !auth.isAdmin) {
    return { req: null, error: 'Admin role is required when attaching host bind mounts.' };
  }
  const approvalErr = hasBindMounts.value
    ? validateOptionalApprovalUuid(approvalRequestId.value)
    : null;
  if (approvalErr) return { req: null, error: approvalErr };

  const env: ContainerEnvSecretInput[] = [];
  for (const row of envRows.value) {
    const k = row.key.trim();
    if (!k && !row.value) continue;
    if (!k) return { req: null, error: 'Environment variable key cannot be empty.' };
    env.push({ key: k, value: row.value });
  }

  const ports: ContainerPortBinding[] = [];
  for (const row of portRows.value) {
    const cPortRaw = String(row.containerPort ?? '').trim();
    const hPortRaw = String(row.hostPort ?? '').trim();
    const hIpRaw = String(row.hostIp ?? '').trim();
    if (!cPortRaw && !hPortRaw && !hIpRaw) continue;
    const cPort = Number.parseInt(cPortRaw, 10);
    if (!Number.isInteger(cPort) || cPort < 1 || cPort > 65_535) {
      return { req: null, error: 'Container port must be between 1 and 65535.' };
    }
    let hPort: number | undefined;
    if (hPortRaw) {
      const parsed = Number.parseInt(hPortRaw, 10);
      if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65_535) {
        return { req: null, error: 'Host port must be between 1 and 65535.' };
      }
      hPort = parsed;
    }
    ports.push({
      ...(hIpRaw ? { host_ip: hIpRaw } : {}),
      ...(hPort !== undefined ? { host_port: hPort } : {}),
      container_port: cPort,
      protocol: row.protocol,
    });
  }

  const mounts: ContainerMountSpec[] = [];
  for (const row of mountRows.value) {
    if (!row.source.trim() && !row.target.trim()) continue;
    if (!row.source.trim() || !row.target.trim()) {
      return { req: null, error: 'Each mount requires both a source and container target path.' };
    }
    mounts.push({
      kind: row.kind,
      source: row.source.trim(),
      target: row.target.trim(),
      read_only: row.readOnly,
    });
  }

  const labels: Record<string, string> = {};
  for (const row of labelRows.value) {
    const k = row.key.trim();
    if (!k && !row.value.trim()) continue;
    if (!k) return { req: null, error: 'Label key cannot be empty.' };
    labels[k] = row.value.trim();
  }

  let retries: number | null = null;
  const retriesRaw = String(restartMaxRetries.value ?? '').trim();
  if (restartPolicy.value === DOCKER_RESTART_POLICY.ON_FAILURE && retriesRaw) {
    const parsed = Number.parseInt(retriesRaw, 10);
    if (!Number.isInteger(parsed) || parsed < 0 || parsed > MAX_CONTAINER_RETRIES_ON_FAILURE) {
      return {
        req: null,
        error: `Restart max retries must be between 0 and ${MAX_CONTAINER_RETRIES_ON_FAILURE}.`,
      };
    }
    retries = parsed;
  }

  let memBytes: number | null = null;
  const memRaw = String(memoryLimitMb.value ?? '').trim();
  if (memRaw) {
    const mb = Number(memRaw);
    if (!Number.isFinite(mb) || mb <= 0) {
      return { req: null, error: 'Memory limit (MB) must be a positive number.' };
    }
    memBytes = Math.round(mb * 1024 * 1024);
  }

  let nanoCpus: number | null = null;
  const cpusRaw = String(cpusLimit.value ?? '').trim();
  if (cpusRaw) {
    const cpus = Number(cpusRaw);
    if (!Number.isFinite(cpus) || cpus <= 0) {
      return { req: null, error: 'CPU limit must be a positive number.' };
    }
    nanoCpus = Math.round(cpus * 1_000_000_000);
  }

  const bindsPresent = mounts.some((m) => m.kind === DOCKER_MOUNT_KIND.BIND);
  const req: CreateContainerRequest = {
    node_id: targetNodeId.value,
    name: containerName.value.trim(),
    image: imageRef.value.trim(),
    pull_policy: pullPolicy.value,
    restart_policy: restartPolicy.value,
    ...(retries !== null ? { restart_max_retries: retries } : {}),
    env,
    ports,
    mounts,
    allow_bind_mounts: bindsPresent,
    ...(networkName.value.trim() ? { network: networkName.value.trim() } : {}),
    ...(splitArgs(cmdRaw.value).length > 0 ? { cmd: splitArgs(cmdRaw.value) } : {}),
    ...(splitArgs(entrypointRaw.value).length > 0
      ? { entrypoint: splitArgs(entrypointRaw.value) }
      : {}),
    ...(workingDir.value.trim() ? { working_dir: workingDir.value.trim() } : {}),
    ...(hostname.value.trim() ? { hostname: hostname.value.trim() } : {}),
    ...(Object.keys(labels).length > 0 ? { labels } : {}),
    ...(memBytes !== null ? { memory_limit_bytes: memBytes } : {}),
    ...(nanoCpus !== null ? { nano_cpus: nanoCpus } : {}),
    start: startImmediately.value,
    ...(registryId.value ? { registry_id: registryId.value } : {}),
  };
  return { req, error: null };
}

const bindApprovalPayload = computed<Record<string, unknown> | null>(() => {
  if (!hasBindMounts.value) return null;
  const built = buildRequestOrError();
  if (!built.req) return null;
  return buildCreateContainerBindApprovalPayload(built.req);
});

const bindTargetId = computed(() =>
  targetNodeId.value && containerName.value.trim()
    ? `${targetNodeId.value}:${containerName.value.trim()}`
    : '',
);

function cancelStepUpIfWaiting(): void {
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
}

async function handleSubmit(): Promise<void> {
  if (submitting.value) return;
  const built = buildRequestOrError();
  if (built.error || !built.req) {
    errorMessage.value = built.error ?? 'Check container form inputs.';
    return;
  }

  submitting.value = true;
  errorMessage.value = null;
  controller?.abort();
  const ctrl = new AbortController();
  controller = ctrl;

  try {
    let stepUpToken: string | undefined;
    const bindsPresent = Boolean(built.req.allow_bind_mounts);
    if (bindsPresent && !auth.canUseSoloStepUp) {
      awaitingStepUp = true;
      try {
        const tok = await app.requestStepUp({
          actionSummary: `Create Container with Bind Mounts (${built.req.name})`,
          resourceId: bindTargetId.value,
          action: ACTION_DOCKER_CONTAINER_BIND_MOUNT,
          targetId: bindTargetId.value,
        });
        if (!tok) return;
        stepUpToken = tok;
      } finally {
        awaitingStepUp = false;
      }
    }

    const res = await createDockerContainer(built.req, stepUpToken, {
      approvalRequestId: bindsPresent ? approvalRequestId.value.trim() || undefined : undefined,
      signal: ctrl.signal,
    });
    if (ctrl.signal.aborted) return;
    wipeSecretDrafts();
    emit('created', res.data);
    emit('close');
  } catch (err) {
    if (isAbortError(err)) return;
    if (isFourEyesApprovalRequiredError(err)) {
      serverRequiresFourEyes.value = true;
    }
    errorMessage.value = err instanceof Error ? err.message : 'Failed to create container.';
  } finally {
    if (controller === ctrl) {
      controller = null;
      submitting.value = false;
    }
  }
}

function wipeSecretDrafts(): void {
  envRows.value = [];
}

function handleClose(): void {
  if (submitting.value) return;
  controller?.abort();
  cancelStepUpIfWaiting();
  wipeSecretDrafts();
  emit('close');
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open && !submitting.value && !app.stepUpPrompt) {
    event.preventDefault();
    handleClose();
  }
}

watch(
  () => props.open,
  (isOpen) => {
    if (isOpen) {
      resetForm();
      window.addEventListener('keydown', onKeydown);
    } else {
      window.removeEventListener('keydown', onKeydown);
      controller?.abort();
      cancelStepUpIfWaiting();
      wipeSecretDrafts();
    }
  },
  { immediate: true },
);

watch(
  () => auth.workspaceId,
  () => {
    controller?.abort();
    cancelStepUpIfWaiting();
    wipeSecretDrafts();
  },
);

onBeforeUnmount(() => {
  wipeSecretDrafts();
});

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown);
  controller?.abort();
  cancelStepUpIfWaiting();
  wipeSecretDrafts();
});
</script>

<template>
  <Teleport to="body">
    <div
      v-if="open"
      class="modal-backdrop z-100"
      data-testid="create-container-modal"
      @click.self="handleClose"
    >
      <section class="modal-dialog create-dialog" role="dialog" aria-modal="true" :aria-labelledby="titleId">
        <header class="modal-head">
          <div class="head-meta">
            <h2 :id="titleId" class="modal-title">Create Docker Container</h2>
            <span class="sub-copy">Deploy a hardened standalone container with pull policy, ports, mounts, and resource caps.</span>
          </div>
          <button
            type="button"
            class="btn btn-ghost icon-btn"
            aria-label="Close create container dialog"
            :disabled="submitting"
            @click="handleClose"
          >
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div v-if="errorMessage" class="alert-banner" role="alert" data-testid="create-ctr-error">
          <BaseIcon name="alert-circle" :size="15" />
          <span>{{ errorMessage }}</span>
        </div>

        <form class="create-form" data-testid="create-ctr-form" @submit.prevent="handleSubmit">
          <div class="grid-two">
            <div class="field-group">
              <label :for="nodeIdAttr" class="field-label">Target Docker Host</label>
              <select
                :id="nodeIdAttr"
                v-model="targetNodeId"
                class="select"
                data-testid="create-ctr-node-select"
                :disabled="submitting"
              >
                <option v-for="n in dockerNodes" :key="n.id" :value="n.id">
                  {{ n.hostname }} ({{ n.tunnel_connected ? 'online' : n.status }})
                </option>
              </select>
            </div>
            <div class="field-group">
              <label :for="nameIdAttr" class="field-label">Container Name</label>
              <input
                :id="nameIdAttr"
                v-model="containerName"
                type="text"
                class="input font-mono"
                placeholder="e.g. edge-api"
                data-testid="create-ctr-name-input"
                :disabled="submitting"
                required
              />
            </div>
          </div>

          <div class="grid-two">
            <div class="field-group">
              <label :for="imageIdAttr" class="field-label">Image</label>
              <input
                :id="imageIdAttr"
                v-model="imageRef"
                type="text"
                class="input font-mono"
                placeholder="e.g. nginx:1.27-alpine"
                data-testid="create-ctr-image-input"
                :disabled="submitting"
                required
              />
            </div>
            <div class="field-group">
              <label :for="pullIdAttr" class="field-label">Image Pull Policy</label>
              <select
                :id="pullIdAttr"
                v-model="pullPolicy"
                class="select"
                data-testid="create-ctr-pull-policy-select"
                :disabled="submitting"
              >
                <option :value="DOCKER_PULL_POLICY.MISSING">Pull if missing (default)</option>
                <option :value="DOCKER_PULL_POLICY.ALWAYS">Always pull latest</option>
                <option :value="DOCKER_PULL_POLICY.NEVER">Never pull (local only)</option>
              </select>
            </div>
          </div>

          <div class="grid-three">
            <div class="field-group">
              <label :for="regIdAttr" class="field-label">Private Registry (Optional)</label>
              <select
                :id="regIdAttr"
                v-model="registryId"
                class="select"
                data-testid="create-ctr-registry-select"
                :disabled="submitting"
              >
                <option value="">Public / Anonymous</option>
                <option v-for="r in registries" :key="r.id" :value="r.id">
                  {{ r.name }} ({{ r.server_address }})
                </option>
              </select>
            </div>
            <div class="field-group">
              <label :for="restartIdAttr" class="field-label">Restart Policy</label>
              <select
                :id="restartIdAttr"
                v-model="restartPolicy"
                class="select"
                data-testid="create-ctr-restart-select"
                :disabled="submitting"
              >
                <option :value="DOCKER_RESTART_POLICY.UNLESS_STOPPED">Unless Stopped</option>
                <option :value="DOCKER_RESTART_POLICY.ALWAYS">Always</option>
                <option :value="DOCKER_RESTART_POLICY.ON_FAILURE">On Failure</option>
                <option :value="DOCKER_RESTART_POLICY.NO">No</option>
              </select>
            </div>
            <div class="field-group">
              <label :for="netIdAttr" class="field-label">Network</label>
              <input
                :id="netIdAttr"
                v-model="networkName"
                type="text"
                class="input font-mono"
                placeholder="bridge, none, or custom network"
                data-testid="create-ctr-network-input"
                :disabled="submitting"
              />
            </div>
          </div>

          <div class="inline-row">
            <label :for="startIdAttr" class="check-row">
              <input
                :id="startIdAttr"
                v-model="startImmediately"
                type="checkbox"
                class="ui-switch"
                data-testid="create-ctr-start-checkbox"
                :disabled="submitting"
              />
              <span>Start container immediately after creation</span>
            </label>
            <div
              v-if="restartPolicy === DOCKER_RESTART_POLICY.ON_FAILURE"
              class="retries-wrap"
            >
              <label :for="retriesIdAttr" class="field-label">Max Retries</label>
              <input
                :id="retriesIdAttr"
                v-model="restartMaxRetries"
                type="number"
                min="0"
                :max="MAX_CONTAINER_RETRIES_ON_FAILURE"
                class="input input-sm retries-input font-mono"
                :disabled="submitting"
              />
            </div>
          </div>

          <!-- Dynamic Environment Variables -->
          <section class="dyn-section">
            <div class="dyn-head">
              <span class="field-label">Environment Variables ({{ envRows.length }})</span>
              <button
                type="button"
                class="btn btn-secondary btn-xs"
                data-testid="create-ctr-add-env-btn"
                :disabled="submitting || envRows.length >= MAX_CONTAINER_ENV_VARS"
                @click="addEnvRow"
              >
                <BaseIcon name="plus" :size="12" />
                <span>Add Env</span>
              </button>
            </div>
            <div v-for="(row, idx) in envRows" :key="row.id" class="dyn-row env-row">
              <input
                v-model="row.key"
                type="text"
                class="input input-sm font-mono"
                placeholder="KEY"
                :aria-label="`Env key ${idx + 1}`"
                :data-testid="`create-ctr-env-key-${idx}`"
                :disabled="submitting"
              />
              <div class="secret-input-wrap">
                <input
                  v-model="row.value"
                  :type="row.revealed ? 'text' : 'password'"
                  class="input input-sm font-mono"
                  placeholder="Value"
                  autocomplete="off"
                  :aria-label="`Env value ${idx + 1}`"
                  :data-testid="`create-ctr-env-val-${idx}`"
                  :disabled="submitting"
                />
                <button
                  type="button"
                  class="btn btn-ghost icon-btn"
                  :aria-label="row.revealed ? 'Hide env value' : 'Show env value'"
                  @click="row.revealed = !row.revealed"
                >
                  <BaseIcon :name="row.revealed ? 'eye-off' : 'eye'" :size="13" />
                </button>
              </div>
              <button
                type="button"
                class="btn btn-ghost icon-btn"
                aria-label="Remove env variable"
                :disabled="submitting"
                @click="removeEnvRow(row.id)"
              >
                <BaseIcon name="trash" :size="13" />
              </button>
            </div>
          </section>

          <!-- Dynamic Port Mappings -->
          <section class="dyn-section">
            <div class="dyn-head">
              <span class="field-label">Port Mappings ({{ portRows.length }})</span>
              <button
                type="button"
                class="btn btn-secondary btn-xs"
                data-testid="create-ctr-add-port-btn"
                :disabled="submitting || portRows.length >= MAX_CONTAINER_PORTS"
                @click="addPortRow"
              >
                <BaseIcon name="plus" :size="12" />
                <span>Add Port</span>
              </button>
            </div>
            <div v-for="(row, idx) in portRows" :key="row.id" class="dyn-row port-row">
              <input
                v-model="row.hostIp"
                type="text"
                class="input input-sm font-mono"
                placeholder="Optional bind IP"
                :aria-label="`Host IP ${idx + 1}`"
                :data-testid="`create-ctr-port-ip-${idx}`"
                :disabled="submitting"
              />
              <input
                v-model="row.hostPort"
                type="number"
                min="1"
                max="65535"
                class="input input-sm font-mono"
                placeholder="Host port"
                :aria-label="`Host port ${idx + 1}`"
                :data-testid="`create-ctr-port-host-${idx}`"
                :disabled="submitting"
              />
              <input
                v-model="row.containerPort"
                type="number"
                min="1"
                max="65535"
                class="input input-sm font-mono"
                placeholder="Container port"
                :aria-label="`Container port ${idx + 1}`"
                :data-testid="`create-ctr-port-container-${idx}`"
                :disabled="submitting"
              />
              <select
                v-model="row.protocol"
                class="select select-sm font-mono"
                :aria-label="`Protocol ${idx + 1}`"
                :data-testid="`create-ctr-port-proto-${idx}`"
                :disabled="submitting"
              >
                <option :value="DOCKER_PORT_PROTOCOL.TCP">tcp</option>
                <option :value="DOCKER_PORT_PROTOCOL.UDP">udp</option>
              </select>
              <button
                type="button"
                class="btn btn-ghost icon-btn"
                aria-label="Remove port mapping"
                :disabled="submitting"
                @click="removePortRow(row.id)"
              >
                <BaseIcon name="trash" :size="13" />
              </button>
            </div>
          </section>

          <!-- Dynamic Volume / Bind Mounts -->
          <section class="dyn-section">
            <div class="dyn-head">
              <span class="field-label">Volumes &amp; Bind Mounts ({{ mountRows.length }})</span>
              <button
                type="button"
                class="btn btn-secondary btn-xs"
                data-testid="create-ctr-add-mount-btn"
                :disabled="submitting || mountRows.length >= MAX_CONTAINER_MOUNTS"
                @click="addMountRow"
              >
                <BaseIcon name="plus" :size="12" />
                <span>Add Mount</span>
              </button>
            </div>
            <div v-for="(row, idx) in mountRows" :key="row.id" class="dyn-row mount-row">
              <select
                v-model="row.kind"
                class="select select-sm"
                :aria-label="`Mount type ${idx + 1}`"
                :data-testid="`create-ctr-mount-kind-${idx}`"
                :disabled="submitting"
              >
                <option :value="DOCKER_MOUNT_KIND.VOLUME">Named Volume</option>
                <option :value="DOCKER_MOUNT_KIND.BIND">Host Bind Mount</option>
              </select>
              <input
                v-model="row.source"
                type="text"
                class="input input-sm font-mono"
                :placeholder="row.kind === DOCKER_MOUNT_KIND.BIND ? '/opt/data' : 'volume-name'"
                :aria-label="`Mount source ${idx + 1}`"
                :data-testid="`create-ctr-mount-source-${idx}`"
                :disabled="submitting"
              />
              <input
                v-model="row.target"
                type="text"
                class="input input-sm font-mono"
                placeholder="/app/data"
                :aria-label="`Mount target ${idx + 1}`"
                :data-testid="`create-ctr-mount-target-${idx}`"
                :disabled="submitting"
              />
              <label class="ro-check">
                <input v-model="row.readOnly" type="checkbox" :disabled="submitting" />
                <span>RO</span>
              </label>
              <button
                type="button"
                class="btn btn-ghost icon-btn"
                aria-label="Remove mount"
                :disabled="submitting"
                @click="removeMountRow(row.id)"
              >
                <BaseIcon name="trash" :size="13" />
              </button>
            </div>

            <div v-if="hasBindMounts" class="warn-banner" role="status" data-testid="create-ctr-bind-warning">
              <BaseIcon name="shield" :size="15" />
              <span>
                Host bind mounts require Admin authorization{{ auth.canUseSoloStepUp ? ' (audited Solo DevOps mode)' : ' + Step-Up TOTP' }}.
                Protected system trees and daemon sockets are rejected server-side.
              </span>
            </div>

            <FourEyesApprovalBar
              v-if="showFourEyes"
              v-model="approvalRequestId"
              :action-kind="ACTION_DOCKER_CONTAINER_BIND_MOUNT"
              :target-id="bindTargetId"
              :target-label="containerName.trim() || 'new-container'"
              :payload="bindApprovalPayload"
              :mandatory="showFourEyes"
              input-test-id="create-ctr-approval-input"
              :disabled="submitting"
            />
          </section>

          <!-- Labels -->
          <section class="dyn-section">
            <div class="dyn-head">
              <span class="field-label">Labels ({{ labelRows.length }})</span>
              <button
                type="button"
                class="btn btn-secondary btn-xs"
                data-testid="create-ctr-add-label-btn"
                :disabled="submitting"
                @click="addLabelRow"
              >
                <BaseIcon name="plus" :size="12" />
                <span>Add Label</span>
              </button>
            </div>
            <div v-for="(row, idx) in labelRows" :key="row.id" class="dyn-row label-row">
              <input
                v-model="row.key"
                type="text"
                class="input input-sm font-mono"
                placeholder="com.example.role"
                :aria-label="`Label key ${idx + 1}`"
                :disabled="submitting"
              />
              <input
                v-model="row.value"
                type="text"
                class="input input-sm font-mono"
                placeholder="web"
                :aria-label="`Label value ${idx + 1}`"
                :disabled="submitting"
              />
              <button
                type="button"
                class="btn btn-ghost icon-btn"
                aria-label="Remove label"
                :disabled="submitting"
                @click="removeLabelRow(row.id)"
              >
                <BaseIcon name="trash" :size="13" />
              </button>
            </div>
          </section>

          <!-- Advanced Options -->
          <details class="adv-details">
            <summary class="adv-summary">Advanced Runtime Options (Cmd, Entrypoint, Workdir, Limits)</summary>
            <div class="adv-body">
              <div class="grid-two">
                <div class="field-group">
                  <label :for="cmdIdAttr" class="field-label">Command Args</label>
                  <input :id="cmdIdAttr" v-model="cmdRaw" type="text" class="input input-sm font-mono" placeholder="e.g. nginx -g daemon_off" :disabled="submitting" />
                </div>
                <div class="field-group">
                  <label :for="epIdAttr" class="field-label">Entrypoint Args</label>
                  <input :id="epIdAttr" v-model="entrypointRaw" type="text" class="input input-sm font-mono" placeholder="e.g. /docker-entrypoint.sh" :disabled="submitting" />
                </div>
              </div>
              <div class="grid-two">
                <div class="field-group">
                  <label :for="wdIdAttr" class="field-label">Working Directory</label>
                  <input :id="wdIdAttr" v-model="workingDir" type="text" class="input input-sm font-mono" placeholder="/app" :disabled="submitting" />
                </div>
                <div class="field-group">
                  <label :for="hostIdAttr" class="field-label">Hostname</label>
                  <input :id="hostIdAttr" v-model="hostname" type="text" class="input input-sm font-mono" placeholder="web-01" :disabled="submitting" />
                </div>
              </div>
              <div class="grid-two">
                <div class="field-group">
                  <label :for="memIdAttr" class="field-label">Memory Limit (MB)</label>
                  <input :id="memIdAttr" v-model="memoryLimitMb" type="number" min="4" class="input input-sm font-mono" placeholder="512" :disabled="submitting" />
                </div>
                <div class="field-group">
                  <label :for="cpuIdAttr" class="field-label">CPU Limit (Cores)</label>
                  <input :id="cpuIdAttr" v-model="cpusLimit" type="number" min="0.1" step="0.1" class="input input-sm font-mono" placeholder="1.0" :disabled="submitting" />
                </div>
              </div>
            </div>
          </details>

          <footer class="modal-actions">
            <button type="button" class="btn btn-secondary" :disabled="submitting" @click="handleClose">
              Cancel
            </button>
            <button
              type="submit"
              class="btn btn-primary"
              data-testid="create-ctr-submit-btn"
              :disabled="submitting || !targetNodeId"
            >
              <span v-if="submitting" class="spinner" aria-hidden="true" />
              <span>{{ submitting ? 'Creating...' : startImmediately ? 'Create & Start Container' : 'Create Container' }}</span>
            </button>
          </footer>
        </form>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.create-dialog { width: min(820px, 96vw); max-height: 92vh; overflow-y: auto; display: flex; flex-direction: column; gap: 12px; }
.modal-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; }
.head-meta { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.create-form { display: flex; flex-direction: column; gap: 12px; }
.grid-two { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.grid-three { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; }
.inline-row { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.check-row { display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-caption); color: var(--text-secondary); cursor: pointer; }
.retries-wrap { display: inline-flex; align-items: center; gap: 8px; }
.retries-input { width: 84px; }
.dyn-section { display: flex; flex-direction: column; gap: 8px; padding: 10px 12px; border-radius: var(--rounded-md); background-color: var(--surface-1); border: 1px solid var(--color-border-subtle); }
.dyn-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.dyn-row { display: grid; gap: 8px; align-items: center; }
.env-row { grid-template-columns: minmax(0, 1fr) minmax(0, 1.4fr) auto; }
.secret-input-wrap { display: flex; align-items: center; gap: 4px; min-width: 0; }
.port-row { grid-template-columns: minmax(0, 1.1fr) minmax(0, 0.8fr) minmax(0, 0.9fr) 82px auto; }
.mount-row { grid-template-columns: 145px minmax(0, 1fr) minmax(0, 1fr) auto auto; }
.label-row { grid-template-columns: minmax(0, 1fr) minmax(0, 1fr) auto; }
.ro-check { display: inline-flex; align-items: center; gap: 4px; font-size: 11px; color: var(--text-secondary); white-space: nowrap; }
.warn-banner { display: flex; align-items: flex-start; gap: 8px; padding: 8px 10px; border-radius: var(--rounded-md); background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); font-size: var(--text-caption); }
.adv-details { padding: 10px 12px; border-radius: var(--rounded-md); background-color: var(--surface-1); border: 1px solid var(--color-border-subtle); }
.adv-summary { font-size: var(--text-caption); font-weight: 600; color: var(--text-secondary); cursor: pointer; }
.adv-body { margin-top: 10px; display: flex; flex-direction: column; gap: 10px; }
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; padding-top: 10px; border-top: 1px solid var(--color-border-subtle); }
@media (max-width: 767.98px) {
  .grid-two, .grid-three, .env-row, .port-row, .mount-row, .label-row { grid-template-columns: minmax(0, 1fr); }
}
</style>
