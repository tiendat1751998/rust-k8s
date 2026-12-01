<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, useId, watch } from 'vue';
import {
  buildApprovalHelper,
  computeCanonicalSha256Hex,
  deployDockerStack,
  MAX_COMPOSE_YAML_BYTES,
  normalizeSortedRegistryIds,
  previewDockerStack,
  validateDockerResourceName,
  validateOptionalApprovalUuid,
  type DeployStackResponse,
  type DockerStackDto,
  type PreviewStackResponse,
} from '@/api/workloads';
import type { HostSummaryDto } from '@/api/hosts';
import type { ContainerRegistryDto } from '@/api/registries';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import { isAbortError, truncateDigest } from '@/utils/format';

const SAMPLE_COMPOSE_YAML = `services:
  web:
    image: nginx:1.27-alpine
    ports:
      - "8080:80"
    restart: unless-stopped`;

const props = withDefaults(
  defineProps<{
    open: boolean;
    dockerNodes: HostSummaryDto[];
    registries: ContainerRegistryDto[];
    initialStack?: DockerStackDto | null;
    requireFourEyes?: boolean;
  }>(),
  {
    initialStack: null,
    requireFourEyes: false,
  },
);

const emit = defineEmits<{
  close: [];
  deployed: [result: DeployStackResponse];
}>();

const app = useAppStore();
const auth = useAuthStore();
const uid = useId();
const titleId = `stk-title-${uid}`;
const nodeIdAttr = `stk-node-${uid}`;
const nameIdAttr = `stk-name-${uid}`;
const nameErrId = `stk-name-err-${uid}`;
const yamlIdAttr = `stk-yaml-${uid}`;
const yamlErrId = `stk-yaml-err-${uid}`;
const approvalIdAttr = `stk-apr-${uid}`;
const approvalErrId = `stk-apr-err-${uid}`;

const closeBtnRef = ref<HTMLButtonElement | null>(null);
const targetNodeId = ref('');
const stackName = ref('');
const composeYaml = ref(SAMPLE_COMPOSE_YAML);
const selectedRegistryIds = ref<string[]>([]);
const approvalRequestId = ref('');

const previewing = ref(false);
const submitting = ref(false);
const errorMessage = ref<string | null>(null);
const previewNotice = ref<string | null>(null);
const previewResult = ref<PreviewStackResponse | null>(null);
const previewFingerprint = ref('');
const helperSha256 = ref<string | null>(null);
const helperExpanded = ref(false);
const copiedField = ref<'json' | 'sha' | null>(null);

let previewController: AbortController | null = null;
let copyTimer: ReturnType<typeof setTimeout> | null = null;
let awaitingStepUp = false;
let previousFocused: HTMLElement | null = null;

function pickDefaultNodeId(nodes: HostSummaryDto[]): string {
  const online = nodes.find((n) => n.status === 'online' || n.tunnel_connected);
  return online?.id ?? nodes[0]?.id ?? '';
}

function makeFingerprint(nodeId: string, name: string, yaml: string): string {
  return `${nodeId}|${name.trim()}|${yaml}`;
}

const currentFingerprint = computed(() =>
  makeFingerprint(targetNodeId.value, stackName.value, composeYaml.value),
);

const isPreviewFresh = computed(
  () => Boolean(previewResult.value) && previewFingerprint.value === currentFingerprint.value,
);

const activeBindMounts = computed(
  () => Boolean(isPreviewFresh.value && previewResult.value?.has_bind_mounts),
);

const nameError = computed(() => {
  if (!stackName.value.trim()) return 'Stack name is required.';
  return validateDockerResourceName(stackName.value, 'Stack name');
});

const yamlError = computed(() => {
  if (!composeYaml.value.trim()) return 'Compose YAML specification is required.';
  const bytes = new TextEncoder().encode(composeYaml.value).length;
  if (bytes > MAX_COMPOSE_YAML_BYTES) {
    return `Compose YAML exceeds ${MAX_COMPOSE_YAML_BYTES} bytes (${bytes} bytes).`;
  }
  return null;
});

const approvalError = computed(() => {
  if (!activeBindMounts.value) return null;
  return validateOptionalApprovalUuid(approvalRequestId.value);
});

const formValidationError = computed(() => {
  if (!targetNodeId.value) return 'Select a target Docker or Swarm node.';
  return nameError.value ?? yamlError.value ?? approvalError.value ?? null;
});

const sortedSelectedRegistries = computed(() =>
  normalizeSortedRegistryIds(selectedRegistryIds.value),
);

const approvalHelper = computed(() => {
  if (!activeBindMounts.value || !previewResult.value) return null;
  const cleanName = stackName.value.trim();
  const payload = {
    node_id: targetNodeId.value,
    name: cleanName,
    spec_sha256: previewResult.value.spec_sha256,
    registry_ids: sortedSelectedRegistries.value,
  };
  return buildApprovalHelper(
    'docker.stack.bind_mount',
    `${targetNodeId.value}:${cleanName}`,
    payload,
  );
});

watch(
  () => approvalHelper.value?.canonical_json,
  async (jsonStr) => {
    if (!jsonStr || !activeBindMounts.value || !previewResult.value) {
      helperSha256.value = null;
      return;
    }
    const cleanName = stackName.value.trim();
    helperSha256.value = await computeCanonicalSha256Hex({
      node_id: targetNodeId.value,
      name: cleanName,
      spec_sha256: previewResult.value.spec_sha256,
      registry_ids: sortedSelectedRegistries.value,
    });
  },
);

function toggleRegistrySelection(id: string): void {
  if (selectedRegistryIds.value.includes(id)) {
    selectedRegistryIds.value = selectedRegistryIds.value.filter((item) => item !== id);
  } else {
    selectedRegistryIds.value = [...selectedRegistryIds.value, id];
  }
}

async function copyHelperText(kind: 'json' | 'sha', text: string | null | undefined): Promise<void> {
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    copiedField.value = kind;
    if (copyTimer) clearTimeout(copyTimer);
    copyTimer = setTimeout(() => {
      copiedField.value = null;
    }, 2000);
  } catch {
    errorMessage.value = 'Clipboard copy unavailable in this browser context.';
  }
}

function handleClose(): void {
  if (submitting.value || previewing.value) return;
  previewController?.abort();
  errorMessage.value = null;
  previewNotice.value = null;
  emit('close');
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open && !submitting.value && !previewing.value && !app.stepUpPrompt) {
    event.preventDefault();
    handleClose();
  }
}

watch(
  [() => props.open, () => props.initialStack?.id],
  async ([isOpen]) => {
    if (isOpen) {
      previousFocused =
        document.activeElement instanceof HTMLElement ? document.activeElement : null;
      if (props.initialStack) {
        targetNodeId.value = props.initialStack.node_id;
        stackName.value = props.initialStack.name;
        composeYaml.value = props.initialStack.compose_yaml;
      } else {
        targetNodeId.value = pickDefaultNodeId(props.dockerNodes);
        stackName.value = '';
        composeYaml.value = SAMPLE_COMPOSE_YAML;
      }
      selectedRegistryIds.value = [];
      approvalRequestId.value = '';
      errorMessage.value = null;
      previewNotice.value = null;
      previewResult.value = null;
      previewFingerprint.value = '';
      helperExpanded.value = false;
      window.addEventListener('keydown', onKeydown);
      await nextTick();
      closeBtnRef.value?.focus();
    } else {
      previewController?.abort();
      window.removeEventListener('keydown', onKeydown);
      if (awaitingStepUp) {
        awaitingStepUp = false;
        app.cancelStepUp();
      }
      previousFocused?.focus();
      previousFocused = null;
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  previewController?.abort();
  if (copyTimer) clearTimeout(copyTimer);
  window.removeEventListener('keydown', onKeydown);
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
});

async function runPreview(): Promise<PreviewStackResponse | null> {
  if (!targetNodeId.value || nameError.value || yamlError.value || previewing.value) return null;
  previewController?.abort();
  const reqController = new AbortController();
  previewController = reqController;
  previewing.value = true;
  errorMessage.value = null;
  previewNotice.value = null;
  const fp = currentFingerprint.value;
  try {
    const res = await previewDockerStack(
      {
        node_id: targetNodeId.value,
        name: stackName.value.trim(),
        compose_yaml: composeYaml.value,
      },
      reqController.signal,
    );
    if (reqController.signal.aborted) return null;
    previewResult.value = res.data;
    previewFingerprint.value = fp;
    return res.data;
  } catch (err) {
    if (isAbortError(err) || reqController.signal.aborted) return null;
    errorMessage.value = err instanceof Error ? err.message : 'Compose YAML validation failed.';
    return null;
  } finally {
    if (previewController === reqController) {
      previewing.value = false;
    }
  }
}

async function handleSubmitDeploy(): Promise<void> {
  if (submitting.value || previewing.value || formValidationError.value) return;

  let activePreview = isPreviewFresh.value ? previewResult.value : null;
  if (!activePreview) {
    const prevBind = activeBindMounts.value;
    activePreview = await runPreview();
    if (!activePreview) return;
    if (activePreview.has_bind_mounts && !prevBind) {
      previewNotice.value =
        'Host bind mounts detected — review the security callout and optional 4-Eyes approval field below, then click Deploy Stack again to authorize.';
      return;
    }
  }

  if (activePreview.has_bind_mounts && !auth.isAdmin) {
    errorMessage.value = 'Admin role is required to deploy stacks containing host bind mounts.';
    return;
  }
  if (approvalError.value) {
    errorMessage.value = approvalError.value;
    return;
  }

  submitting.value = true;
  errorMessage.value = null;
  previewNotice.value = null;

  const cleanName = stackName.value.trim();
  const nodeId = targetNodeId.value;
  const cleanApproval =
    activePreview.has_bind_mounts && approvalRequestId.value.trim()
      ? approvalRequestId.value.trim()
      : undefined;

  try {
    let stepUpToken: string | undefined;
    if (activePreview.has_bind_mounts) {
      awaitingStepUp = true;
      try {
        const token = await app.requestStepUp({
          actionSummary: `Deploy Compose Stack with Bind Mounts (${cleanName})`,
          resourceId: `${nodeId}:${cleanName}`,
          action: 'stack.deploy_bind_mounts',
          targetId: `${nodeId}:${cleanName}`,
        });
        if (!token) {
          errorMessage.value = 'Step-up TOTP verification was cancelled.';
          return;
        }
        stepUpToken = token;
      } finally {
        awaitingStepUp = false;
      }
    }

    const res = await deployDockerStack(
      {
        node_id: nodeId,
        name: cleanName,
        compose_yaml: composeYaml.value,
        registry_ids: sortedSelectedRegistries.value,
      },
      stepUpToken,
      cleanApproval,
    );
    emit('deployed', res.data);
    emit('close');
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to deploy Docker Compose stack.';
  } finally {
    submitting.value = false;
  }
}
</script>

<template>
  <Teleport to="body">
    <div v-if="open" class="modal-backdrop" @click.self="handleClose">
      <section
        class="modal-dialog stack-deploy-dialog"
        role="dialog"
        aria-modal="true"
        :aria-labelledby="titleId"
      >
        <header class="modal-head">
          <div>
            <h2 :id="titleId" class="modal-title">
              {{ initialStack ? `Update Stack · ${initialStack.name}` : 'Deploy Docker Compose Stack' }}
            </h2>
            <p class="modal-sub">
              Pure-Rust Compose validator enforces fail-closed security policy before reconciling on agent.
            </p>
          </div>
          <button
            ref="closeBtnRef"
            type="button"
            class="btn btn-ghost btn-xs"
            aria-label="Close modal"
            :disabled="submitting || previewing"
            @click="handleClose"
          >
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div v-if="errorMessage" class="alert-banner modal-alert" role="alert">
          <BaseIcon name="alert-circle" :size="16" />
          <span class="err-copy">{{ errorMessage }}</span>
        </div>

        <div v-if="previewNotice" class="warn-banner modal-alert" role="status">
          <BaseIcon name="info" :size="16" />
          <span>{{ previewNotice }}</span>
        </div>

        <form class="deploy-form" data-testid="stack-deploy-form" @submit.prevent="handleSubmitDeploy">
          <div class="form-grid-2">
            <div class="field-group">
              <label :for="nodeIdAttr" class="field-label">Target Docker / Swarm Node</label>
              <select
                :id="nodeIdAttr"
                v-model="targetNodeId"
                data-testid="stack-node-select"
                class="select select-sm"
                :disabled="Boolean(initialStack) || submitting || previewing"
                required
              >
                <option value="" disabled>Select Docker node...</option>
                <option v-for="node in dockerNodes" :key="node.id" :value="node.id">
                  {{ node.hostname }} ({{ node.status === 'online' ? 'Online' : 'Offline' }})
                </option>
              </select>
            </div>

            <div class="field-group">
              <label :for="nameIdAttr" class="field-label">Stack Name</label>
              <input
                :id="nameIdAttr"
                v-model="stackName"
                data-testid="stack-name-input"
                type="text"
                class="input input-sm font-mono"
                placeholder="edge-proxy"
                :readonly="Boolean(initialStack)"
                :disabled="submitting || previewing"
                :aria-invalid="Boolean(nameError)"
                :aria-describedby="nameError ? nameErrId : undefined"
                required
              />
              <span v-if="nameError" :id="nameErrId" class="field-err">{{ nameError }}</span>
            </div>
          </div>

          <div class="field-group">
            <span class="field-label">Private Container Registries (Optional Ephemeral Auth)</span>
            <p v-if="registries.length === 0" class="helper-copy">
              No workspace registries configured — public registries only.
            </p>
            <div v-else class="reg-checklist">
              <label
                v-for="reg in registries"
                :key="reg.id"
                class="reg-check-item"
              >
                <input
                  type="checkbox"
                  :data-testid="`stack-registry-${reg.id}`"
                  :checked="selectedRegistryIds.includes(reg.id)"
                  :disabled="submitting || previewing"
                  @change="toggleRegistrySelection(reg.id)"
                />
                <span class="font-semibold">{{ reg.name }}</span>
                <span class="font-mono helper-copy">{{ reg.server_address }}</span>
                <span v-if="!reg.tls_verify" class="badge badge-amber">TLS Off</span>
              </label>
            </div>
          </div>

          <div class="field-group">
            <label :for="yamlIdAttr" class="field-label">Docker Compose YAML</label>
            <textarea
              :id="yamlIdAttr"
              v-model="composeYaml"
              data-testid="stack-yaml-input"
              rows="10"
              class="input yaml-area font-mono"
              :disabled="submitting || previewing"
              :aria-invalid="Boolean(yamlError)"
              :aria-describedby="yamlError ? yamlErrId : undefined"
              required
            />
            <span v-if="yamlError" :id="yamlErrId" class="field-err">{{ yamlError }}</span>
          </div>

          <div v-if="previewResult" class="preview-panel" data-testid="stack-preview-panel">
            <div class="preview-head">
              <div class="preview-meta">
                <span class="font-semibold">
                  {{ previewResult.existing_stack_id ? 'Update Plan' : 'New Stack Plan' }}
                </span>
                <span class="badge badge-neutral font-mono" :title="previewResult.spec_sha256">
                  SHA {{ truncateDigest(previewResult.spec_sha256, 12) }}
                </span>
                <span v-if="!isPreviewFresh" class="badge badge-amber">Edited since preview</span>
              </div>
              <div class="diff-pills">
                <span v-if="previewResult.diff.added.length" class="badge badge-agent">
                  +{{ previewResult.diff.added.length }} Added
                </span>
                <span v-if="previewResult.diff.changed.length" class="badge badge-amber">
                  ~{{ previewResult.diff.changed.length }} Updated
                </span>
                <span v-if="previewResult.diff.unchanged.length" class="badge badge-neutral">
                  ={{ previewResult.diff.unchanged.length }} Unchanged
                </span>
                <span v-if="previewResult.diff.removed.length" class="badge badge-rose">
                  -{{ previewResult.diff.removed.length }} Removed
                </span>
              </div>
            </div>

            <div class="preview-services">
              <div
                v-for="(svc, svcName) in previewResult.spec.services"
                :key="svcName"
                class="preview-svc-row"
              >
                <div class="preview-svc-top">
                  <span class="font-semibold">{{ svcName }}</span>
                  <span class="font-mono helper-copy">{{ svc.image }}</span>
                  <span class="badge badge-neutral font-mono">×{{ svc.replicas }}</span>
                </div>
                <div v-if="svc.ports.length" class="helper-copy font-mono">
                  Ports: {{ svc.ports.map((p) => `${p.host_port ?? 'auto'}:${p.container_port}/${p.protocol}`).join(', ') }}
                </div>
                <div v-if="svc.volumes.length" class="helper-copy font-mono">
                  Mounts: {{ svc.volumes.map((m) => `${m.kind}:${m.source}→${m.target}${m.read_only ? ':ro' : ''}`).join(', ') }}
                </div>
                <div v-if="svc.networks.length" class="helper-copy font-mono">
                  Networks: {{ svc.networks.join(', ') }}
                </div>
              </div>
            </div>

            <div
              v-if="Object.keys(previewResult.spec.volumes).length || Object.keys(previewResult.spec.networks).length"
              class="preview-res-line helper-copy font-mono"
            >
              <span v-if="Object.keys(previewResult.spec.volumes).length">
                Volumes: {{ Object.keys(previewResult.spec.volumes).join(', ') }}
              </span>
              <span v-if="Object.keys(previewResult.spec.networks).length">
                Networks: {{ Object.keys(previewResult.spec.networks).join(', ') }}
              </span>
            </div>

            <div
              v-if="activeBindMounts"
              class="warn-banner bind-callout"
              data-testid="stack-bind-mount-warning"
              role="status"
            >
              <BaseIcon name="shield" :size="16" />
              <div class="bind-copy">
                <strong>Host Bind Mounts Detected (Privileged Gate)</strong>
                <p>
                  Deploying host bind mounts requires <strong>Admin</strong> role, <strong>30s Step-Up TOTP</strong>
                  (<code>stack.deploy_bind_mounts</code>), and optional 4-Eyes <code>X-Approval-Request-Id</code>
                  (action <code>docker.stack.bind_mount</code>).
                </p>
              </div>
            </div>

            <div v-if="activeBindMounts" class="four-eyes-box">
              <div class="field-group">
                <label :for="approvalIdAttr" class="field-label">
                  4-Eyes Approval Request ID (X-Approval-Request-Id{{ requireFourEyes ? ' — Required by Policy' : ' — Optional UUID' }})
                </label>
                <input
                  :id="approvalIdAttr"
                  v-model="approvalRequestId"
                  data-testid="stack-approval-id-input"
                  type="text"
                  class="input input-sm font-mono"
                  placeholder="01935a7b-4f10-7000-8000-000000000042"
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
                  data-testid="toggle-approval-helper-btn"
                  @click="helperExpanded = !helperExpanded"
                >
                  <span>{{ helperExpanded ? 'Hide' : 'Show' }} Canonical 4-Eyes Payload Helper</span>
                </button>
                <div v-if="helperExpanded" class="helper-payload">
                  <div class="helper-row">
                    <span>Action: <code>{{ approvalHelper.action_kind }}</code></span>
                    <span>Target: <code>{{ approvalHelper.target_id }}</code></span>
                  </div>
                  <pre class="helper-json font-mono">{{ approvalHelper.canonical_json }}</pre>
                  <div class="helper-actions">
                    <button
                      type="button"
                      class="btn btn-secondary btn-xs"
                      @click="copyHelperText('json', approvalHelper.canonical_json)"
                    >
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
          </div>

          <div class="modal-actions">
            <button
              type="button"
              class="btn btn-secondary"
              :disabled="submitting || previewing"
              @click="handleClose"
            >
              Cancel
            </button>
            <button
              type="button"
              class="btn btn-secondary"
              data-testid="stack-preview-btn"
              :disabled="submitting || previewing || !targetNodeId || Boolean(nameError) || Boolean(yamlError)"
              @click="runPreview"
            >
              <span v-if="previewing" class="spinner" aria-hidden="true" />
              <span>Preview &amp; Validate</span>
            </button>
            <button
              type="submit"
              class="btn btn-primary"
              data-testid="stack-deploy-submit-btn"
              :disabled="submitting || previewing || Boolean(formValidationError) || (activeBindMounts && !auth.isAdmin)"
            >
              <span v-if="submitting" class="spinner" aria-hidden="true" />
              <span>{{ submitting ? 'Deploying...' : 'Deploy Stack' }}</span>
            </button>
          </div>
        </form>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.stack-deploy-dialog { width: min(740px, 96vw); }
.modal-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 10px; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.modal-sub { margin-top: 3px; font-size: var(--text-caption); color: var(--text-muted); }
.modal-alert { margin-top: 12px; }
.err-copy { flex: 1; }
.deploy-form { margin-top: 14px; display: flex; flex-direction: column; gap: 12px; }
.form-grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
.helper-copy { font-size: 11px; color: var(--text-muted); }
.field-err { font-size: var(--text-caption); color: var(--color-status-offline); }
.reg-checklist {
  max-height: 110px;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 8px 10px;
  border-radius: var(--rounded-md);
  background-color: var(--bg-surface);
  border: 1px solid var(--color-border-subtle);
}
.reg-check-item { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; font-size: var(--text-caption); cursor: pointer; }
.yaml-area { height: auto; min-height: 180px; padding: 10px; font-size: 12px; line-height: 1.45; resize: vertical; }
.preview-panel {
  padding: 12px;
  border-radius: var(--rounded-md);
  background-color: var(--bg-surface);
  border: 1px solid var(--color-border-strong);
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.preview-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.preview-meta, .diff-pills { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; font-size: var(--text-caption); }
.preview-services { display: flex; flex-direction: column; gap: 6px; }
.preview-svc-row {
  padding: 8px 10px;
  border-radius: var(--rounded-sm);
  background-color: var(--bg-card);
  border: 1px solid var(--color-border-subtle);
  display: flex;
  flex-direction: column;
  gap: 3px;
}
.preview-svc-top { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; font-size: var(--text-caption); }
.preview-res-line { display: flex; flex-wrap: wrap; gap: 12px; }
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
.bind-copy p { margin-top: 3px; }
.four-eyes-box { display: flex; flex-direction: column; gap: 8px; }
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
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
@media (max-width: 767.98px) {
  .form-grid-2 { grid-template-columns: 1fr; }
}
</style>
