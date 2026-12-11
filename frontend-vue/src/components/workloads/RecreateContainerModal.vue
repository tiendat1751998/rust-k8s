<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import { ApiError } from '@/api/client';
import {
  isFourEyesApprovalRequiredError,
  validateOptionalApprovalUuid,
} from '@/api/approvals';
import {
  ACTION_DOCKER_CONTAINER_BIND_MOUNT,
  DEFAULT_CONTAINER_STOP_TIMEOUT_SECS,
  DOCKER_PORT_PROTOCOL,
  DOCKER_RESTART_POLICY,
  MAX_CONTAINER_STOP_TIMEOUT_SECS,
  MAX_RECREATE_CPU_MILLICORES,
  MAX_RECREATE_MEMORY_MB,
  MIN_RECREATE_CPU_MILLICORES,
  MIN_RECREATE_MEMORY_MB,
  PRIVILEGED_PORT_THRESHOLD,
  buildRecreateContainerBindApprovalPayload,
  computeEnvOverridesSha256,
  extractRecreateResultFromDetails,
  recreateDockerContainer,
  type ContainerEnvSecretInput,
  type ContainerPortBinding,
  type DockerPortProtocol,
  type DockerRestartPolicy,
  type RecreateContainerResult,
} from '@/api/dockerOps';
import type { ContainerRegistryDto } from '@/api/registries';
import {
  dockerCompositeContainerId,
  extractRawWorkloadId,
  type WorkloadSummary,
} from '@/api/workloads';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import { isAbortError } from '@/utils/format';

const props = withDefaults(
  defineProps<{
    open: boolean;
    workload: WorkloadSummary | null;
    registries: ContainerRegistryDto[];
    requireFourEyes?: boolean;
  }>(),
  { requireFourEyes: false },
);

const emit = defineEmits<{
  close: [];
  recreated: [result: RecreateContainerResult];
}>();

const app = useAppStore();
const auth = useAuthStore();
const uid = useId();
const titleId = `recreate-ctr-title-${uid}`;
const imageIdAttr = `recreate-ctr-image-${uid}`;
const pullIdAttr = `recreate-ctr-pull-${uid}`;
const timeoutIdAttr = `recreate-ctr-timeout-${uid}`;
const regIdAttr = `recreate-ctr-reg-${uid}`;
const bindsIdAttr = `recreate-ctr-binds-${uid}`;

const newImage = ref('');
const pullImage = ref(true);
const stopTimeoutSecs = ref(String(DEFAULT_CONTAINER_STOP_TIMEOUT_SECS));
const registryId = ref('');
const allowBindMounts = ref(false);
const allowExistingVolumes = ref(false);
const restartPolicy = ref<DockerRestartPolicy | ''>('');
const memoryMbInput = ref('');
const cpuMillicoresInput = ref('');
const envOverrides = ref<Array<{ key: string; value: string }>>([]);
const envOverridesSha256 = ref<string | null>(null);
const portBindings = ref<
  Array<{ hostIp: string; hostPort: string; containerPort: string; protocol: DockerPortProtocol }>
>([]);
const allowPrivilegedPorts = ref(false);
const approvalRequestId = ref('');
const serverRequiresFourEyes = ref(false);
const submitting = ref(false);
const errorMessage = ref<string | null>(null);
const resultSummary = ref<RecreateContainerResult | null>(null);

const hasPrivilegedPort = computed(() =>
  portBindings.value.some((row) => {
    const parsed = Number.parseInt(String(row.hostPort ?? '').trim(), 10);
    return Number.isInteger(parsed) && parsed > 0 && parsed < PRIVILEGED_PORT_THRESHOLD;
  }),
);

const requirePrivilegedRecreate = computed(
  () =>
    allowBindMounts.value ||
    allowExistingVolumes.value ||
    allowPrivilegedPorts.value ||
    hasPrivilegedPort.value,
);

let envShaEpoch = 0;

async function refreshEnvOverridesSha(): Promise<void> {
  const myEpoch = ++envShaEpoch;
  const clean: ContainerEnvSecretInput[] = envOverrides.value
    .map((r) => ({ key: String(r.key ?? '').trim(), value: r.value }))
    .filter((r) => r.key.length > 0);
  const digest = await computeEnvOverridesSha256(clean);
  if (myEpoch === envShaEpoch) {
    envOverridesSha256.value = digest;
  }
}

function addEnvOverride(): void {
  envOverrides.value.push({ key: '', value: '' });
}

function removeEnvOverride(index: number): void {
  envOverrides.value.splice(index, 1);
}

function addPortBinding(): void {
  portBindings.value.push({
    hostIp: '',
    hostPort: '',
    containerPort: '',
    protocol: DOCKER_PORT_PROTOCOL.TCP,
  });
}

function removePortBinding(index: number): void {
  portBindings.value.splice(index, 1);
}

let controller: AbortController | null = null;
let awaitingStepUp = false;

const rawContainerId = computed(() => (props.workload ? extractRawWorkloadId(props.workload) : ''));
const compositeId = computed(() =>
  props.workload ? dockerCompositeContainerId(props.workload) : '',
);
const showFourEyes = computed(
  () => requirePrivilegedRecreate.value && (props.requireFourEyes || serverRequiresFourEyes.value),
);

const parsedTimeoutSecs = computed(() => {
  const parsed = Number.parseInt(String(stopTimeoutSecs.value ?? '').trim(), 10);
  if (!Number.isInteger(parsed)) return DEFAULT_CONTAINER_STOP_TIMEOUT_SECS;
  return Math.max(1, Math.min(MAX_CONTAINER_STOP_TIMEOUT_SECS, parsed));
});

const parsedPortsForApproval = computed<ContainerPortBinding[]>(() => {
  const out: ContainerPortBinding[] = [];
  for (const row of portBindings.value) {
    const hostIpRaw = String(row.hostIp ?? '').trim();
    const hPortRaw = String(row.hostPort ?? '').trim();
    const cPortRaw = String(row.containerPort ?? '').trim();
    if (!hPortRaw && !cPortRaw && !hostIpRaw) continue;
    const cPort = Number.parseInt(cPortRaw, 10);
    if (!Number.isInteger(cPort) || cPort < 1 || cPort > 65535) continue;
    let hPort: number | undefined;
    if (hPortRaw) {
      const parsed = Number.parseInt(hPortRaw, 10);
      if (Number.isInteger(parsed) && parsed >= 1 && parsed <= 65535) hPort = parsed;
    }
    out.push({
      ...(hostIpRaw ? { host_ip: hostIpRaw } : {}),
      ...(hPort !== undefined ? { host_port: hPort } : {}),
      container_port: cPort,
      protocol: row.protocol,
    });
  }
  return out;
});

const approvalPayload = computed<Record<string, unknown> | null>(() => {
  if (!props.workload || !requirePrivilegedRecreate.value) return null;
  if (hasPrivilegedPort.value && !allowPrivilegedPorts.value) return null;
  const envKeys = envOverrides.value.map((r) => String(r.key ?? '').trim()).filter(Boolean);
  if (envKeys.length > 0 && !envOverridesSha256.value) return null;
  const memRaw = String(memoryMbInput.value ?? '').trim();
  const memParsed = memRaw !== '' ? Number.parseInt(memRaw, 10) : NaN;
  const cpuRaw = String(cpuMillicoresInput.value ?? '').trim();
  const cpuParsed = cpuRaw !== '' ? Number.parseInt(cpuRaw, 10) : NaN;
  return buildRecreateContainerBindApprovalPayload({
    nodeId: props.workload.node_id ?? '',
    containerId: rawContainerId.value,
    newImage: newImage.value.trim() || null,
    pullImage: pullImage.value,
    stopTimeoutSecs: parsedTimeoutSecs.value,
    registryId: registryId.value || null,
    allowBindMounts: allowBindMounts.value,
    allowExistingVolumes: allowExistingVolumes.value,
    allowPrivilegedPorts: allowPrivilegedPorts.value,
    envOverrideKeys: envKeys,
    envOverridesSha256: envOverridesSha256.value,
    portBindings: parsedPortsForApproval.value.length > 0 ? parsedPortsForApproval.value : null,
    restartPolicy: restartPolicy.value || null,
    memoryMb: Number.isInteger(memParsed) ? memParsed : null,
    cpuMillicores: Number.isInteger(cpuParsed) ? cpuParsed : null,
  });
});

function cancelStepUpIfWaiting(): void {
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
}

async function handleSubmit(): Promise<void> {
  if (!props.workload || submitting.value) return;
  if (requirePrivilegedRecreate.value && !auth.isAdmin) {
    errorMessage.value =
      'Admin role is required for privileged container recreate (bind mounts, existing volumes, or privileged ports <1024).';
    return;
  }
  if (hasPrivilegedPort.value && !allowPrivilegedPorts.value) {
    errorMessage.value = `Binding host ports below ${PRIVILEGED_PORT_THRESHOLD} requires enabling "Allow privileged host ports (<1024)" (Admin required).`;
    return;
  }

  let parsedMemoryMb: number | null = null;
  const memRaw = String(memoryMbInput.value ?? '').trim();
  if (memRaw !== '') {
    const n = Number.parseInt(memRaw, 10);
    if (!Number.isInteger(n) || n < MIN_RECREATE_MEMORY_MB || n > MAX_RECREATE_MEMORY_MB) {
      errorMessage.value = `Memory limit must be between ${MIN_RECREATE_MEMORY_MB} and ${MAX_RECREATE_MEMORY_MB} MiB.`;
      return;
    }
    parsedMemoryMb = n;
  }

  let parsedCpuMillicores: number | null = null;
  const cpuRaw = String(cpuMillicoresInput.value ?? '').trim();
  if (cpuRaw !== '') {
    const n = Number.parseInt(cpuRaw, 10);
    if (!Number.isInteger(n) || n < MIN_RECREATE_CPU_MILLICORES || n > MAX_RECREATE_CPU_MILLICORES) {
      errorMessage.value = `CPU limit must be between ${MIN_RECREATE_CPU_MILLICORES} and ${MAX_RECREATE_CPU_MILLICORES} millicores.`;
      return;
    }
    parsedCpuMillicores = n;
  }

  const parsedEnvOverrides: ContainerEnvSecretInput[] = [];
  for (const row of envOverrides.value) {
    const key = String(row.key ?? '').trim();
    if (!key && !row.value) continue;
    if (!key) {
      errorMessage.value = 'Environment override variable name cannot be empty.';
      return;
    }
    parsedEnvOverrides.push({ key, value: row.value });
  }

  const parsedPorts: ContainerPortBinding[] = [];
  for (const row of portBindings.value) {
    const hostIpRaw = String(row.hostIp ?? '').trim();
    const hPortRaw = String(row.hostPort ?? '').trim();
    const cPortRaw = String(row.containerPort ?? '').trim();
    if (!hPortRaw && !cPortRaw && !hostIpRaw) continue;
    const cPort = Number.parseInt(cPortRaw, 10);
    if (!Number.isInteger(cPort) || cPort < 1 || cPort > 65535) {
      errorMessage.value = 'Container port must be an integer between 1 and 65535.';
      return;
    }
    let hPort: number | undefined;
    if (hPortRaw) {
      const parsed = Number.parseInt(hPortRaw, 10);
      if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535) {
        errorMessage.value = 'Host port must be an integer between 1 and 65535.';
        return;
      }
      hPort = parsed;
    }
    parsedPorts.push({
      ...(hostIpRaw ? { host_ip: hostIpRaw } : {}),
      ...(hPort !== undefined ? { host_port: hPort } : {}),
      container_port: cPort,
      protocol: row.protocol,
    });
  }

  const approvalErr = requirePrivilegedRecreate.value
    ? validateOptionalApprovalUuid(approvalRequestId.value)
    : null;
  if (approvalErr) {
    errorMessage.value = approvalErr;
    return;
  }

  submitting.value = true;
  errorMessage.value = null;
  resultSummary.value = null;
  controller?.abort();
  const ctrl = new AbortController();
  controller = ctrl;

  try {
    let stepUpToken: string | undefined;
    if (requirePrivilegedRecreate.value && !auth.canUseSoloStepUp) {
      awaitingStepUp = true;
      try {
        const tok = await app.requestStepUp({
          actionSummary: `Privileged Container Recreate (${props.workload.name})`,
          resourceId: compositeId.value,
          action: ACTION_DOCKER_CONTAINER_BIND_MOUNT,
          targetId: compositeId.value,
        });
        if (!tok) return;
        stepUpToken = tok;
      } finally {
        awaitingStepUp = false;
      }
    }

    const res = await recreateDockerContainer(
      compositeId.value,
      {
        new_image: newImage.value.trim() || null,
        pull_image: pullImage.value,
        stop_timeout_secs: parsedTimeoutSecs.value,
        registry_id: registryId.value || null,
        allow_bind_mounts: allowBindMounts.value,
        ...(allowExistingVolumes.value ? { allow_existing_volumes: true } : {}),
        ...(parsedEnvOverrides.length > 0 ? { env_overrides: parsedEnvOverrides } : {}),
        ...(parsedPorts.length > 0 ? { port_bindings: parsedPorts } : {}),
        ...(allowPrivilegedPorts.value ? { allow_privileged_ports: true } : {}),
        ...(restartPolicy.value ? { restart_policy: restartPolicy.value } : {}),
        ...(parsedMemoryMb !== null ? { memory_mb: parsedMemoryMb } : {}),
        ...(parsedCpuMillicores !== null ? { cpu_millicores: parsedCpuMillicores } : {}),
      },
      stepUpToken,
      {
        approvalRequestId: requirePrivilegedRecreate.value
          ? approvalRequestId.value.trim() || undefined
          : undefined,
        signal: ctrl.signal,
      },
    );
    if (ctrl.signal.aborted) return;
    resultSummary.value = res.data;
    emit('recreated', res.data);
  } catch (err) {
    if (isAbortError(err)) return;
    if (isFourEyesApprovalRequiredError(err)) {
      serverRequiresFourEyes.value = true;
    }
    if (err instanceof ApiError && err.details) {
      const diag = extractRecreateResultFromDetails(err.details);
      if (diag) {
        resultSummary.value = diag;
      }
    }
    errorMessage.value = err instanceof Error ? err.message : 'Failed to recreate container.';
  } finally {
    if (controller === ctrl) {
      controller = null;
      submitting.value = false;
    }
  }
}

function handleClose(): void {
  if (submitting.value) return;
  controller?.abort();
  cancelStepUpIfWaiting();
  emit('close');
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open && !submitting.value && !app.stepUpPrompt) {
    event.preventDefault();
    handleClose();
  }
}

watch(
  envOverrides,
  () => {
    void refreshEnvOverridesSha();
  },
  { deep: true },
);

watch(
  [() => props.open, () => props.workload?.id],
  ([isOpen]) => {
    if (isOpen && props.workload) {
      newImage.value = props.workload.image ?? '';
      pullImage.value = true;
      stopTimeoutSecs.value = String(DEFAULT_CONTAINER_STOP_TIMEOUT_SECS);
      registryId.value = '';
      allowBindMounts.value = false;
      allowExistingVolumes.value = false;
      restartPolicy.value = '';
      memoryMbInput.value = '';
      cpuMillicoresInput.value = '';
      envOverrides.value = [];
      envOverridesSha256.value = null;
      portBindings.value = [];
      allowPrivilegedPorts.value = false;
      approvalRequestId.value = '';
      serverRequiresFourEyes.value = false;
      errorMessage.value = null;
      resultSummary.value = null;
      window.addEventListener('keydown', onKeydown);
    } else {
      window.removeEventListener('keydown', onKeydown);
      controller?.abort();
      cancelStepUpIfWaiting();
    }
  },
  { immediate: true },
);

watch(
  () => auth.workspaceId,
  () => {
    controller?.abort();
    cancelStepUpIfWaiting();
  },
);

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown);
  controller?.abort();
  cancelStepUpIfWaiting();
});
</script>

<template>
  <Teleport to="body">
    <div
      v-if="open && workload"
      class="modal-backdrop z-100"
      data-testid="recreate-container-modal"
      @click.self="handleClose"
    >
      <section class="modal-dialog recreate-dialog" role="dialog" aria-modal="true" :aria-labelledby="titleId">
        <header class="modal-head">
          <div class="head-meta">
            <h2 :id="titleId" class="modal-title">Recreate Container · {{ workload.name }}</h2>
            <span class="sub-copy font-mono">
              {{ workload.node_name || workload.node_id || 'Docker host' }} · current: {{ workload.image || '--' }}
            </span>
          </div>
          <button
            type="button"
            class="btn btn-ghost icon-btn"
            aria-label="Close recreate container dialog"
            :disabled="submitting"
            @click="handleClose"
          >
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div v-if="errorMessage" class="alert-banner" role="alert" data-testid="recreate-ctr-error">
          <BaseIcon name="alert-circle" :size="15" />
          <span>{{ errorMessage }}</span>
        </div>

        <section
          v-if="resultSummary"
          class="summary-card"
          data-testid="recreate-summary-card"
          role="status"
        >
          <div class="summary-head">
            <span
              class="badge font-mono"
              :class="resultSummary.recreated ? 'badge-teal' : 'badge-amber'"
            >
              {{ resultSummary.recreated ? 'Recreated' : resultSummary.rolled_back ? 'Rolled Back' : 'Failed' }}
            </span>
            <span class="font-mono sub-copy">{{ resultSummary.image }}</span>
          </div>
          <dl class="summary-kv font-mono">
            <div><dt>Old ID</dt><dd>{{ resultSummary.old_container_id }}</dd></div>
            <div><dt>New ID</dt><dd>{{ resultSummary.new_container_id ?? '--' }}</dd></div>
            <div><dt>Was Running</dt><dd>{{ resultSummary.was_running ? 'yes' : 'no' }}</dd></div>
          </dl>
          <p v-if="resultSummary.failure_reason" class="warn-copy">{{ resultSummary.failure_reason }}</p>
          <p v-if="resultSummary.rollback_error" class="warn-copy">{{ resultSummary.rollback_error }}</p>
          <ul v-if="(resultSummary.warnings ?? []).length > 0" class="warn-list font-mono">
            <li v-for="(w, idx) in resultSummary.warnings" :key="idx">{{ w }}</li>
          </ul>
        </section>

        <form class="recreate-form" data-testid="recreate-ctr-form" @submit.prevent="handleSubmit">
          <div class="field-group">
            <label :for="imageIdAttr" class="field-label">Target Image Tag</label>
            <input
              :id="imageIdAttr"
              v-model="newImage"
              type="text"
              class="input font-mono"
              placeholder="Leave unchanged to recreate on current tag"
              data-testid="recreate-new-image-input"
              :disabled="submitting"
            />
          </div>

          <div class="grid-two">
            <div class="field-group">
              <label :for="regIdAttr" class="field-label">Private Registry (Optional)</label>
              <select
                :id="regIdAttr"
                v-model="registryId"
                class="select"
                data-testid="recreate-registry-select"
                :disabled="submitting"
              >
                <option value="">Public / Anonymous</option>
                <option v-for="r in registries" :key="r.id" :value="r.id">
                  {{ r.name }} ({{ r.server_address }})
                </option>
              </select>
            </div>
            <div class="field-group">
              <label :for="timeoutIdAttr" class="field-label">Graceful Stop Timeout (secs)</label>
              <input
                :id="timeoutIdAttr"
                v-model="stopTimeoutSecs"
                type="number"
                min="1"
                :max="MAX_CONTAINER_STOP_TIMEOUT_SECS"
                class="input font-mono"
                data-testid="recreate-stop-timeout-input"
                :disabled="submitting"
              />
            </div>
          </div>

          <label :for="pullIdAttr" class="check-row">
            <input
              :id="pullIdAttr"
              v-model="pullImage"
              type="checkbox"
              class="ui-switch"
              data-testid="recreate-pull-image-checkbox"
              :disabled="submitting"
            />
            <span>Pull latest image before stopping the existing container</span>
          </label>

          <label :for="bindsIdAttr" class="check-row">
            <input
              :id="bindsIdAttr"
              v-model="allowBindMounts"
              type="checkbox"
              class="ui-switch"
              data-testid="recreate-allow-binds-checkbox"
              :disabled="submitting"
            />
            <span>Allow existing host bind mounts during recreate (Admin required)</span>
          </label>

          <label class="check-row">
            <input
              v-model="allowExistingVolumes"
              type="checkbox"
              class="ui-switch"
              data-testid="recreate-allow-volumes-checkbox"
              :disabled="submitting"
            />
            <span>Preserve existing named Docker volumes during recreate (Admin required)</span>
          </label>

          <fieldset class="overrides-section" data-testid="recreate-overrides-section">
            <legend class="overrides-legend">Runtime Overrides (Optional — leave blank to keep current)</legend>

            <div class="grid-three">
              <div class="field-group">
                <label class="field-label">Restart Policy</label>
                <select
                  v-model="restartPolicy"
                  class="select select-sm font-mono"
                  data-testid="recreate-restart-policy-select"
                  :disabled="submitting"
                >
                  <option value="">Keep current</option>
                  <option :value="DOCKER_RESTART_POLICY.NO">no</option>
                  <option :value="DOCKER_RESTART_POLICY.ALWAYS">always</option>
                  <option :value="DOCKER_RESTART_POLICY.UNLESS_STOPPED">unless-stopped</option>
                  <option :value="DOCKER_RESTART_POLICY.ON_FAILURE">on-failure</option>
                </select>
              </div>
              <div class="field-group">
                <label class="field-label">Memory (MiB)</label>
                <input
                  v-model="memoryMbInput"
                  type="number"
                  :min="MIN_RECREATE_MEMORY_MB"
                  :max="MAX_RECREATE_MEMORY_MB"
                  placeholder="64..65536"
                  class="input input-sm font-mono"
                  data-testid="recreate-memory-mb-input"
                  :disabled="submitting"
                />
              </div>
              <div class="field-group">
                <label class="field-label">CPU (millicores)</label>
                <input
                  v-model="cpuMillicoresInput"
                  type="number"
                  :min="MIN_RECREATE_CPU_MILLICORES"
                  :max="MAX_RECREATE_CPU_MILLICORES"
                  placeholder="100..64000"
                  class="input input-sm font-mono"
                  data-testid="recreate-cpu-millicores-input"
                  :disabled="submitting"
                />
              </div>
            </div>

            <div class="override-list-block">
              <div class="override-list-head">
                <span class="field-label">Environment Overrides</span>
                <button
                  type="button"
                  class="btn btn-ghost btn-xs"
                  data-testid="recreate-add-env-btn"
                  :disabled="submitting"
                  @click="addEnvOverride"
                >
                  <BaseIcon name="plus" :size="12" />
                  <span>Add Env</span>
                </button>
              </div>
              <div
                v-for="(row, idx) in envOverrides"
                :key="`env-${idx}`"
                class="override-row"
              >
                <input
                  v-model="row.key"
                  type="text"
                  class="input input-sm font-mono"
                  placeholder="KEY"
                  :data-testid="`recreate-env-key-${idx}`"
                  :disabled="submitting"
                />
                <input
                  v-model="row.value"
                  type="text"
                  class="input input-sm font-mono"
                  placeholder="value"
                  :data-testid="`recreate-env-val-${idx}`"
                  :disabled="submitting"
                />
                <button
                  type="button"
                  class="btn btn-ghost btn-xs"
                  aria-label="Remove env override"
                  :disabled="submitting"
                  @click="removeEnvOverride(idx)"
                >
                  <BaseIcon name="x" :size="13" />
                </button>
              </div>
            </div>

            <div class="override-list-block">
              <div class="override-list-head">
                <span class="field-label">Port Bindings Override</span>
                <button
                  type="button"
                  class="btn btn-ghost btn-xs"
                  data-testid="recreate-add-port-btn"
                  :disabled="submitting"
                  @click="addPortBinding"
                >
                  <BaseIcon name="plus" :size="12" />
                  <span>Add Port</span>
                </button>
              </div>
              <div
                v-for="(row, idx) in portBindings"
                :key="`port-${idx}`"
                class="override-port-row"
              >
                <input
                  v-model="row.hostIp"
                  type="text"
                  class="input input-sm font-mono"
                  placeholder="Host IP (optional)"
                  :data-testid="`recreate-port-ip-${idx}`"
                  :disabled="submitting"
                />
                <input
                  v-model="row.hostPort"
                  type="number"
                  min="1"
                  max="65535"
                  class="input input-sm font-mono"
                  placeholder="Host port"
                  :data-testid="`recreate-port-host-${idx}`"
                  :disabled="submitting"
                />
                <input
                  v-model="row.containerPort"
                  type="number"
                  min="1"
                  max="65535"
                  class="input input-sm font-mono"
                  placeholder="Container port"
                  :data-testid="`recreate-port-container-${idx}`"
                  :disabled="submitting"
                />
                <select
                  v-model="row.protocol"
                  class="select select-sm font-mono"
                  :data-testid="`recreate-port-proto-${idx}`"
                  :disabled="submitting"
                >
                  <option :value="DOCKER_PORT_PROTOCOL.TCP">tcp</option>
                  <option :value="DOCKER_PORT_PROTOCOL.UDP">udp</option>
                </select>
                <button
                  type="button"
                  class="btn btn-ghost btn-xs"
                  aria-label="Remove port binding"
                  :disabled="submitting"
                  @click="removePortBinding(idx)"
                >
                  <BaseIcon name="x" :size="13" />
                </button>
              </div>
              <label v-if="portBindings.length > 0" class="check-row">
                <input
                  v-model="allowPrivilegedPorts"
                  type="checkbox"
                  class="ui-switch"
                  data-testid="recreate-allow-priv-ports-checkbox"
                  :disabled="submitting"
                />
                <span>Allow privileged host ports (&lt;1024 — Admin required)</span>
              </label>
              <div v-if="hasPrivilegedPort" class="warn-banner" role="status" data-testid="recreate-priv-port-hint">
                <BaseIcon name="shield" :size="15" />
                <span>Privileged host ports (&lt;1024) require Admin role and explicit <code>allow_privileged_ports</code> confirmation.</span>
              </div>
            </div>
          </fieldset>

          <div v-if="allowBindMounts" class="warn-banner" role="status">
            <BaseIcon name="shield" :size="15" />
            <span>
              Recreating containers with host bind mounts requires <code>allow_bind_mounts: true</code> and Admin authorization.
              Automatic backup-and-rollback restores the previous container if startup fails.
            </span>
          </div>

          <FourEyesApprovalBar
            v-if="showFourEyes"
            v-model="approvalRequestId"
            :action-kind="ACTION_DOCKER_CONTAINER_BIND_MOUNT"
            :target-id="compositeId"
            :target-label="workload.name"
            :payload="approvalPayload"
            :mandatory="showFourEyes"
            input-test-id="recreate-approval-input"
            :disabled="submitting"
          />

          <footer class="modal-actions">
            <button type="button" class="btn btn-secondary" :disabled="submitting" @click="handleClose">
              Close
            </button>
            <button
              type="submit"
              class="btn btn-primary"
              data-testid="recreate-ctr-submit-btn"
              :disabled="submitting"
            >
              <span v-if="submitting" class="spinner" aria-hidden="true" />
              <span>{{ submitting ? 'Recreating...' : 'Pull & Recreate' }}</span>
            </button>
          </footer>
        </form>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.recreate-dialog { width: min(580px, 95vw); max-height: 90vh; overflow-y: auto; display: flex; flex-direction: column; gap: 12px; }
.modal-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; }
.head-meta { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.sub-copy { font-size: 11px; color: var(--text-muted); overflow-wrap: anywhere; }
.recreate-form { display: flex; flex-direction: column; gap: 12px; }
.grid-two { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.grid-three { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px; }
.overrides-section { margin: 0; padding: 12px; border-radius: var(--rounded-md); border: 1px solid var(--color-border-subtle); background: var(--surface-1); display: flex; flex-direction: column; gap: 10px; }
.overrides-legend { padding: 0 6px; font-size: 11px; font-weight: 600; color: var(--text-muted); }
.override-list-block { display: flex; flex-direction: column; gap: 6px; }
.override-list-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.override-row { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1.3fr) auto; gap: 6px; align-items: center; }
.override-port-row { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 0.8fr) minmax(0, 0.9fr) 76px auto; gap: 6px; align-items: center; }
.check-row { display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-caption); color: var(--text-secondary); cursor: pointer; }
.warn-banner { display: flex; align-items: flex-start; gap: 8px; padding: 8px 10px; border-radius: var(--rounded-md); background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); font-size: var(--text-caption); }
.summary-card { display: flex; flex-direction: column; gap: 8px; padding: 10px 12px; border-radius: var(--rounded-md); background-color: var(--surface-1); border: 1px solid var(--color-border-strong); }
.summary-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.summary-kv { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 8px; margin: 0; font-size: 11px; }
.summary-kv dt { color: var(--text-muted); }
.summary-kv dd { margin: 2px 0 0; color: var(--text-primary); word-break: break-all; }
.warn-copy { margin: 0; font-size: var(--text-caption); color: var(--color-status-warning); }
.warn-list { margin: 0; padding-left: 16px; font-size: 11px; color: var(--color-status-warning); }
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; padding-top: 10px; border-top: 1px solid var(--color-border-subtle); }
@media (max-width: 639.98px) {
  .grid-two, .grid-three, .summary-kv, .override-row, .override-port-row { grid-template-columns: minmax(0, 1fr); }
}
</style>
