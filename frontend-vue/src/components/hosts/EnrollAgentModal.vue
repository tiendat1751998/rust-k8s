<script setup lang="ts">
import { onUnmounted, ref, useId, watch } from 'vue';
import {
  issueAgentToken,
  type ClusterSummaryDto,
  type IssuedAgentTokenResponse,
} from '@/api/hosts';
import type { RuntimeKind } from '@/api/telemetry';
import BaseIcon from '@/components/common/BaseIcon.vue';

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
const clusterId = ref('');
const submitting = ref(false);
const errorMessage = ref<string | null>(null);
const issued = ref<IssuedAgentTokenResponse | null>(null);
const copied = ref(false);
let copyTimer: ReturnType<typeof setTimeout> | null = null;

function clearCopyTimer(): void {
  if (copyTimer) {
    clearTimeout(copyTimer);
    copyTimer = null;
  }
}

function handleClose(): void {
  clearCopyTimer();
  issued.value = null;
  errorMessage.value = null;
  copied.value = false;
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
      clusterId.value = '';
      errorMessage.value = null;
      issued.value = null;
      copied.value = false;
      window.addEventListener('keydown', onKeydown);
    } else {
      clearCopyTimer();
      issued.value = null;
      copied.value = false;
      window.removeEventListener('keydown', onKeydown);
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  clearCopyTimer();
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
      cluster_id: clusterId.value || null,
    });
    issued.value = res.data;
    emit('enrolled');
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to issue enrollment token.';
  } finally {
    submitting.value = false;
  }
}

async function copySnippet(): Promise<void> {
  if (!issued.value || typeof navigator === 'undefined' || !navigator.clipboard) return;
  try {
    await navigator.clipboard.writeText(issued.value.enroll_snippet);
    copied.value = true;
    clearCopyTimer();
    copyTimer = setTimeout(() => {
      copied.value = false;
      copyTimer = null;
    }, 1500);
  } catch {
    // Ignore clipboard rejection.
  }
}
</script>

<template>
  <Teleport to="body">
    <div v-if="open" class="modal-backdrop" @click.self="!submitting && handleClose()">
      <section class="modal-dialog enroll-dialog" role="dialog" aria-modal="true" :aria-labelledby="titleId">
        <header class="modal-head">
          <h2 :id="titleId" class="modal-title">Enroll Zero-SSH Edge Host</h2>
          <button type="button" class="btn btn-ghost btn-xs" aria-label="Close modal" @click="handleClose">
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
            <label :for="runtimeId" class="field-label">Runtime Kind</label>
            <select :id="runtimeId" v-model="runtimeKind" class="select" :disabled="submitting">
              <option value="bare_metal">Bare-Metal Linux (bare_metal)</option>
              <option value="docker">Standalone Docker (docker)</option>
              <option value="docker_swarm">Docker Swarm (docker_swarm)</option>
              <option value="kubernetes">Kubernetes Node (kubernetes)</option>
            </select>
          </div>

          <div v-if="clusters.length > 0" class="field-group">
            <label :for="clusterIdEl" class="field-label">Cluster Binding (Optional)</label>
            <select :id="clusterIdEl" v-model="clusterId" class="select" :disabled="submitting">
              <option value="">None (Standalone)</option>
              <option v-for="c in clusters" :key="c.id" :value="c.id">{{ c.name }} ({{ c.kind }})</option>
            </select>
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
            Single-use enrollment token issued for <strong class="font-mono">{{ issued.hostname }}</strong>.
            Copy this snippet now — the token will be masked and cleared on close.
          </p>
          <pre class="snippet-pre font-mono">{{ issued.enroll_snippet }}</pre>
          <p class="issued-help">
            On <strong class="font-mono">{{ issued.hostname }}</strong>, place
            <code class="font-mono">CONTROL_PLANE_URL</code> and
            <code class="font-mono">AGENT_AUTH_TOKEN</code> in
            <code class="font-mono">/etc/k8s-agent/secrets.env</code>
            (<code class="font-mono">chmod 0600</code>), then deploy the static binary using
            <code class="font-mono">./deploy-agent.sh</code>.
          </p>
          <div class="modal-actions">
            <button type="button" class="btn btn-secondary btn-sm" @click="copySnippet">
              <BaseIcon :name="copied ? 'check' : 'copy'" :size="14" />
              <span>{{ copied ? 'Copied' : 'Copy Install Command' }}</span>
            </button>
            <button type="button" class="btn btn-primary btn-sm" @click="handleClose">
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
.enroll-form, .issued-box { margin-top: 14px; display: flex; flex-direction: column; gap: 12px; }
.issued-note { font-size: var(--text-body-sm); color: var(--text-secondary); }
.issued-help { margin: 0; font-size: var(--text-caption); color: var(--text-muted); line-height: 1.45; }
.snippet-pre {
  margin: 0;
  padding: 10px 12px;
  border-radius: var(--rounded-md);
  background-color: var(--bg-terminal);
  border: 1px solid var(--color-border-subtle);
  font-size: 11.5px;
  white-space: pre-wrap;
  word-break: break-all;
}
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 4px; }
</style>
