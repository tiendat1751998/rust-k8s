<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import type { PlaybookDto } from '@/api/automation';
import { listClusters, type ClusterSummaryDto } from '@/api/hosts';
import { listDockerStacks, type DockerStackDto } from '@/api/workloads';
import {
  GITOPS_TARGET_KIND,
  MAX_GITOPS_WEBHOOK_NAME_LEN,
  buildGitopsCurlSnippet,
  buildGitopsIngestUrl,
  createGitOpsWebhook,
  type GitopsTargetKind,
  type GitopsWebhookDto,
} from '@/api/m6Gov';
import { APPROVAL_UUID_REGEX } from '@/api/approvals';
import { CAPABILITY } from '@/api/iam';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import EntityTargetSelect, {
  ENTITY_TARGET_KIND,
  type EntityTargetItem,
  type EntityTargetKind,
} from '@/components/common/EntityTargetSelect.vue';
import { isAbortError } from '@/utils/format';
import { FORM_SELECT_UI } from '@/utils/selectUi';

const props = defineProps<{
  open: boolean;
  workspaceId: string;
  playbooks: PlaybookDto[];
}>();

const emit = defineEmits<{
  close: [];
  created: [webhook: GitopsWebhookDto];
}>();

const TARGET_KIND_ITEMS: { label: string; value: GitopsTargetKind }[] = [
  { label: 'Typed Playbook', value: GITOPS_TARGET_KIND.PLAYBOOK },
  { label: 'Docker Stack', value: GITOPS_TARGET_KIND.DOCKER_STACK },
  { label: 'Kubernetes Cluster', value: GITOPS_TARGET_KIND.K8S_CLUSTER },
];

const auth = useAuthStore();
const titleId = `gitops-create-title-${useId()}`;
const nameId = `gitops-name-${useId()}`;
const kindId = `gitops-kind-${useId()}`;
const pickerId = `gitops-picker-${useId()}`;

const name = ref('');
const targetKind = ref<GitopsTargetKind>(GITOPS_TARGET_KIND.PLAYBOOK);
const targetId = ref('');
const requireApproval = ref(true);
const isEnabled = ref(true);

const clusters = ref<ClusterSummaryDto[]>([]);
const stacks = ref<DockerStackDto[]>([]);
const submitting = ref(false);
const errorMessage = ref<string | null>(null);
const revealedWebhook = ref<GitopsWebhookDto | null>(null);

let loadController: AbortController | null = null;

function clearTransientState(): void {
  loadController?.abort();
  loadController = null;
  revealedWebhook.value = null;
  errorMessage.value = null;
  submitting.value = false;
}

async function loadTargetCatalog(): Promise<void> {
  loadController?.abort();
  const ctrl = new AbortController();
  loadController = ctrl;
  try {
    const [clRes, stRes] = await Promise.all([
      auth.can(CAPABILITY.K8S_READ)
        ? listClusters(100, ctrl.signal).catch(() => null)
        : Promise.resolve(null),
      auth.can(CAPABILITY.DOCKER_READ)
        ? listDockerStacks({ limit: 100 }, ctrl.signal).catch(() => null)
        : Promise.resolve(null),
    ]);
    if (ctrl.signal.aborted) return;
    clusters.value = clRes?.data ?? [];
    stacks.value = stRes?.data ?? [];
  } catch (err) {
    if (!isAbortError(err)) {
      // Optional target lookup failure falls back gracefully.
    }
  }
}

const targetEntityKind = computed<EntityTargetKind>(() => {
  if (targetKind.value === GITOPS_TARGET_KIND.K8S_CLUSTER) return ENTITY_TARGET_KIND.CLUSTER;
  if (targetKind.value === GITOPS_TARGET_KIND.DOCKER_STACK) return ENTITY_TARGET_KIND.DEPLOY_APP;
  return ENTITY_TARGET_KIND.PLAYBOOK;
});

const targetEntityItems = computed<readonly EntityTargetItem[] | undefined>(() => {
  if (targetKind.value === GITOPS_TARGET_KIND.PLAYBOOK) {
    return props.playbooks.length > 0
      ? props.playbooks.map((pb) => ({ id: pb.id, name: pb.name, meta: pb.trigger_kind }))
      : undefined;
  }
  if (targetKind.value === GITOPS_TARGET_KIND.DOCKER_STACK) {
    return stacks.value.map((st) => ({ id: st.id, name: st.name, meta: 'docker stack' }));
  }
  return clusters.value.map((cl) => ({
    id: cl.id,
    name: cl.name,
    meta: `${cl.kind} · ${cl.status}`,
  }));
});

const targetPlaceholder = computed(() => {
  if (targetKind.value === GITOPS_TARGET_KIND.K8S_CLUSTER) return 'Select a Kubernetes cluster...';
  if (targetKind.value === GITOPS_TARGET_KIND.DOCKER_STACK) return 'Select a Docker stack...';
  return 'Select a typed playbook...';
});

const validationError = computed<string | null>(() => {
  const cleanName = name.value.trim();
  if (!cleanName) return 'Webhook name is required.';
  if (cleanName.length > MAX_GITOPS_WEBHOOK_NAME_LEN) {
    return `Webhook name cannot exceed ${MAX_GITOPS_WEBHOOK_NAME_LEN} characters.`;
  }
  const cleanTarget = targetId.value.trim();
  if (!APPROVAL_UUID_REGEX.test(cleanTarget)) {
    return 'Select a target resource for this webhook.';
  }
  return null;
});

const originUrl = computed(() =>
  typeof window !== 'undefined' && window.location?.origin ? window.location.origin : '',
);

const revealedIngestUrl = computed(() => {
  if (!revealedWebhook.value) return '';
  return buildGitopsIngestUrl(
    originUrl.value,
    revealedWebhook.value.workspace_id || props.workspaceId,
    revealedWebhook.value.id,
  );
});

const revealedCurlSnippet = computed(() => {
  if (!revealedWebhook.value) return '';
  return buildGitopsCurlSnippet(
    originUrl.value,
    revealedWebhook.value.workspace_id || props.workspaceId,
    revealedWebhook.value.id,
    revealedWebhook.value.webhook_secret,
  );
});

function closeAndWipe(): void {
  if (submitting.value) return;
  clearTransientState();
  emit('close');
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open && !submitting.value) {
    event.preventDefault();
    closeAndWipe();
  }
}

watch(
  () => props.open,
  (isOpen) => {
    if (isOpen) {
      revealedWebhook.value = null;
      errorMessage.value = null;
      name.value = '';
      targetKind.value = GITOPS_TARGET_KIND.PLAYBOOK;
      targetId.value = props.playbooks[0]?.id ?? '';
      requireApproval.value = true;
      isEnabled.value = true;
      window.addEventListener('keydown', onKeydown);
      void loadTargetCatalog();
    } else {
      window.removeEventListener('keydown', onKeydown);
      clearTransientState();
    }
  },
  { immediate: true },
);

watch(targetKind, () => {
  const first = targetEntityItems.value?.[0]?.id ?? '';
  targetId.value = first;
});

watch(
  () => auth.workspaceId,
  () => {
    clearTransientState();
    clusters.value = [];
    stacks.value = [];
  },
);

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown);
  clearTransientState();
});

async function submitWebhook(): Promise<void> {
  if (validationError.value || submitting.value) return;
  submitting.value = true;
  errorMessage.value = null;
  try {
    const res = await createGitOpsWebhook({
      name: name.value.trim(),
      target_kind: targetKind.value,
      target_id: targetId.value.trim(),
      require_approval: requireApproval.value,
      is_enabled: isEnabled.value,
    });
    revealedWebhook.value = res.data;
    emit('created', res.data);
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to create GitOps webhook.';
  } finally {
    submitting.value = false;
  }
}
</script>

<template>
  <Teleport to="body">
    <div v-if="open" class="modal-backdrop" @click.self="closeAndWipe">
      <section class="modal-dialog gitops-modal" role="dialog" aria-modal="true" :aria-labelledby="titleId">
        <header class="modal-head">
          <h2 :id="titleId" class="modal-title">
            {{ revealedWebhook ? 'GitOps HMAC Secret Created' : 'Create GitOps Webhook' }}
          </h2>
          <button type="button" class="btn btn-ghost btn-xs icon-btn" aria-label="Close modal" @click="closeAndWipe">
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div v-if="errorMessage" class="alert-banner modal-alert" role="alert">
          <BaseIcon name="alert-circle" :size="16" />
          <span>{{ errorMessage }}</span>
        </div>

        <div v-if="revealedWebhook" class="reveal-stack" data-testid="gitops-secret-reveal">
          <UAlert
            color="warning"
            variant="subtle"
            title="Copy the HMAC secret now"
            description="For cryptographic safety, this webhook secret is shown once and is wiped from memory when you close this dialog."
          />

          <div v-if="revealedWebhook.webhook_secret" class="reveal-card">
            <div class="reveal-head">
              <span class="field-label">One-Time HMAC Secret</span>
              <CopyButton :value="revealedWebhook.webhook_secret" size="xs" label="Copy Secret" />
            </div>
            <code class="reveal-code font-mono">{{ revealedWebhook.webhook_secret }}</code>
          </div>

          <div class="reveal-card">
            <div class="reveal-head">
              <span class="field-label">Ingest Endpoint URL</span>
              <CopyButton :value="revealedIngestUrl" size="xs" label="Copy URL" />
            </div>
            <code class="reveal-code font-mono">{{ revealedIngestUrl }}</code>
          </div>

          <div class="reveal-card">
            <div class="reveal-head">
              <span class="field-label">Signed Verification Curl Snippet</span>
              <CopyButton :value="revealedCurlSnippet" size="xs" label="Copy Curl" />
            </div>
            <pre class="curl-pre font-mono">{{ revealedCurlSnippet }}</pre>
          </div>

          <footer class="modal-foot">
            <button
              type="button"
              class="btn btn-primary"
              data-testid="gitops-reveal-done-btn"
              @click="closeAndWipe"
            >
              Done
            </button>
          </footer>
        </div>

        <form v-else class="gitops-form" data-testid="gitops-create-form" @submit.prevent="submitWebhook">
          <div class="field-group">
            <label :for="nameId" class="field-label">Webhook Name</label>
            <input
              :id="nameId"
              v-model="name"
              data-testid="gitops-name-input"
              type="text"
              class="input"
              :maxlength="MAX_GITOPS_WEBHOOK_NAME_LEN"
              placeholder="prod-argocd-hook"
              required
            />
          </div>

          <div class="field-group">
            <label :for="kindId" class="field-label">Target Kind</label>
            <USelect
              :id="kindId"
              v-model="targetKind"
              :items="TARGET_KIND_ITEMS"
              value-key="value"
              label-key="label"
              class="w-full"
              :ui="{ ...FORM_SELECT_UI }"
              data-testid="gitops-kind-select"
              aria-label="Target Kind"
            />
          </div>

          <div class="field-group">
            <label :for="pickerId" class="field-label">Target Resource</label>
            <EntityTargetSelect
              :id="pickerId"
              v-model="targetId"
              :entity-kind="targetEntityKind"
              :items="targetEntityItems"
              :placeholder="targetPlaceholder"
              :disabled="submitting"
              test-id="gitops-target-select"
            />
          </div>

          <label class="switch-card">
            <span class="switch-card-label">Require 4-Eyes Approval</span>
            <input v-model="requireApproval" type="checkbox" class="ui-switch" />
          </label>

          <label class="switch-card">
            <span class="switch-card-label">Endpoint Enabled</span>
            <input v-model="isEnabled" type="checkbox" class="ui-switch" />
          </label>

          <p class="stepup-hint">
            Requires TOTP Step-Up verification.
          </p>

          <p v-if="validationError" class="field-err" role="alert">{{ validationError }}</p>

          <footer class="modal-foot">
            <button type="button" class="btn btn-secondary" :disabled="submitting" @click="closeAndWipe">
              Cancel
            </button>
            <button
              type="submit"
              class="btn btn-primary"
              data-testid="gitops-create-submit-btn"
              :disabled="submitting || Boolean(validationError)"
            >
              <span v-if="submitting" class="spinner" aria-hidden="true" />
              <span>Create Webhook</span>
            </button>
          </footer>
        </form>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.gitops-modal {
  width: min(560px, 100%);
  max-height: 90vh;
  overflow-y: auto;
}

.modal-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.modal-title {
  font-size: var(--text-title-sm);
  font-weight: 600;
}

.modal-alert {
  margin-top: 12px;
}

.gitops-form,
.reveal-stack {
  margin-top: 16px;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.reveal-card {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 12px;
  border-radius: var(--rounded-md);
  background-color: var(--surface-1);
  border: 1px solid var(--color-border-subtle);
}

.reveal-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.reveal-code,
.curl-pre {
  margin: 0;
  font-size: 12px;
  color: var(--text-primary);
  word-break: break-all;
  white-space: pre-wrap;
}

.stepup-hint {
  margin: 0;
  font-size: var(--text-caption);
  color: var(--text-muted);
}

.field-err {
  margin: 0;
  font-size: var(--text-caption);
  color: var(--color-status-offline);
}

.modal-foot {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 8px;
  flex-wrap: wrap;
  padding-top: 8px;
}
</style>
