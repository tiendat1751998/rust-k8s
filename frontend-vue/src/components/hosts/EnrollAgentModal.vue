<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import {
  issueAgentToken,
  type ClusterSummaryDto,
  type IssuedAgentTokenResponse,
} from '@/api/hosts';
import type { RuntimeKind } from '@/api/telemetry';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import { MODAL_SELECT_UI } from '@/utils/selectUi';

const modalSelectUi = { ...MODAL_SELECT_UI };

const STANDALONE_SENTINEL = '__standalone__';

const RUNTIME_ITEMS = [
  { value: 'bare_metal', label: 'Bare-Metal Linux' },
  { value: 'docker', label: 'Standalone Docker' },
  { value: 'docker_swarm', label: 'Docker Swarm' },
  { value: 'kubernetes', label: 'Kubernetes Node' },
];

const props = defineProps<{
  open: boolean;
  clusters: ClusterSummaryDto[];
}>();

const emit = defineEmits<{
  close: [];
  enrolled: [];
}>();

const titleId = `enroll-title-${useId()}`;
const hostId = `enroll-host-${useId()}`;
const runtimeId = `enroll-rt-${useId()}`;
const clusterIdEl = `enroll-cluster-${useId()}`;

const hostname = ref('');
const runtimeKind = ref<RuntimeKind>('bare_metal');
const clusterId = ref(STANDALONE_SENTINEL);
const submitting = ref(false);
const errorMessage = ref<string | null>(null);
const issued = ref<IssuedAgentTokenResponse | null>(null);

const clusterItems = computed(() => [
  { value: STANDALONE_SENTINEL, label: 'None (Standalone)' },
  ...props.clusters.map((c) => ({ value: c.id, label: `${c.name} (${c.kind})` })),
]);

function handleClose(): void {
  issued.value = null;
  errorMessage.value = null;
  emit('close');
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open && !submitting.value) {
    event.preventDefault();
    handleClose();
  }
}

watch(
  () => props.open,
  (isOpen) => {
    if (isOpen) {
      hostname.value = '';
      runtimeKind.value = 'bare_metal';
      clusterId.value = STANDALONE_SENTINEL;
      errorMessage.value = null;
      issued.value = null;
      window.addEventListener('keydown', onKeydown);
    } else {
      issued.value = null;
      window.removeEventListener('keydown', onKeydown);
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  issued.value = null;
  window.removeEventListener('keydown', onKeydown);
});

async function submitEnroll(): Promise<void> {
  if (!hostname.value.trim() || submitting.value) return;
  submitting.value = true;
  errorMessage.value = null;
  try {
    const res = await issueAgentToken({
      hostname: hostname.value.trim(),
      runtime_kind: runtimeKind.value,
      cluster_id: clusterId.value === STANDALONE_SENTINEL ? null : clusterId.value || null,
    });
    issued.value = res.data;
    emit('enrolled');
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to issue enrollment token.';
  } finally {
    submitting.value = false;
  }
}
</script>

<template>
  <Teleport to="body">
    <div v-if="open" class="modal-backdrop" @click.self="!submitting && handleClose()">
      <section class="modal-dialog enroll-dialog" role="dialog" aria-modal="true" :aria-labelledby="titleId">
        <header class="modal-head">
          <h2 :id="titleId" class="modal-title">Enroll Zero-SSH Edge Host</h2>
          <button type="button" class="btn btn-ghost icon-btn" aria-label="Close modal" @click="handleClose">
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div v-if="errorMessage" class="alert-banner modal-alert" role="alert">
          <BaseIcon name="alert-circle" :size="16" />
          <span>{{ errorMessage }}</span>
        </div>

        <form v-if="!issued" class="enroll-form" @submit.prevent="submitEnroll">
          <div class="field-group">
            <label :for="hostId" class="field-label">Hostname</label>
            <input
              :id="hostId"
              v-model="hostname"
              type="text"
              class="input font-mono"
              placeholder="edge-node-01.lan"
              required
              :disabled="submitting"
            />
          </div>

          <div class="field-group">
            <span class="field-label">Runtime Kind</span>
            <USelectMenu
              :id="runtimeId"
              v-model="runtimeKind"
              :items="RUNTIME_ITEMS"
              value-key="value"
              label-key="label"
              :search-input="false"
              size="sm"
              color="neutral"
              variant="outline"
              aria-label="Runtime Kind"
              :disabled="submitting"
              :ui="modalSelectUi"
            />
          </div>

          <div v-if="clusters.length > 0" class="field-group">
            <span class="field-label">Cluster Binding</span>
            <USelectMenu
              :id="clusterIdEl"
              v-model="clusterId"
              :items="clusterItems"
              value-key="value"
              label-key="label"
              :search-input="false"
              size="sm"
              color="neutral"
              variant="outline"
              aria-label="Cluster Binding"
              :disabled="submitting"
              :ui="modalSelectUi"
            />
          </div>

          <div class="modal-actions">
            <button type="button" class="btn btn-secondary" :disabled="submitting" @click="handleClose">
              Cancel
            </button>
            <button type="submit" class="btn btn-primary" :disabled="submitting || !hostname.trim()">
              <span v-if="submitting" class="spinner" aria-hidden="true" />
              <span>Generate Single-Use Token</span>
            </button>
          </div>
        </form>

        <div v-else class="issued-box">
          <p class="issued-note">
            Single-use token issued for <strong class="font-mono">{{ issued.hostname }}</strong>; cleared on close.
          </p>
          <div class="snippet-wrap">
            <div class="snippet-bar">
              <span class="font-mono text-xs text-[var(--text-muted)]">Install Command</span>
              <CopyButton :value="issued.enroll_snippet" label="Copy Command" />
            </div>
            <pre class="snippet-pre font-mono">{{ issued.enroll_snippet }}</pre>
          </div>
          <p class="issued-help">
            Place <code class="font-mono">CONTROL_PLANE_URL</code> and <code class="font-mono">AGENT_AUTH_TOKEN</code> in
            <code class="font-mono">/etc/k8s-agent/secrets.env</code> (<code class="font-mono">chmod 0600</code>) and run
            <code class="font-mono">./deploy-agent.sh</code>.
          </p>
          <div class="modal-actions">
            <button type="button" class="btn btn-primary" @click="handleClose">
              Done & Mask Token
            </button>
          </div>
        </div>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.enroll-dialog { width: min(520px, 95vw); }
.modal-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.modal-alert { margin-top: 12px; }
.enroll-form, .issued-box { margin-top: 16px; display: flex; flex-direction: column; gap: 12px; }
.issued-note { font-size: var(--text-body-sm); color: var(--text-secondary); }
.snippet-wrap { display: flex; flex-direction: column; gap: 4px; }
.snippet-bar { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.issued-help { margin: 0; font-size: var(--text-caption); color: var(--text-muted); line-height: 1.45; }
.snippet-pre {
  margin: 0;
  padding: 12px;
  border-radius: var(--rounded-md);
  background-color: var(--bg-terminal);
  border: 1px solid var(--color-border-subtle);
  font-size: 12px;
  white-space: pre-wrap;
  word-break: break-all;
}
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; flex-wrap: wrap; margin-top: 4px; }
</style>
