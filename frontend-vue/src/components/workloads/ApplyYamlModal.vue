<script setup lang="ts">
import { onUnmounted, ref, useId, watch } from 'vue';
import { applyK8sManifest } from '@/api/workloads';
import BaseIcon from '@/components/common/BaseIcon.vue';

const props = defineProps<{
  open: boolean;
  defaultNamespace?: string;
  clusterId?: string;
}>();

const emit = defineEmits<{
  close: [];
  applied: [];
}>();

const titleId = `apply-title-${useId()}`;
const nsInputId = `apply-ns-${useId()}`;
const manifestId = `apply-yaml-${useId()}`;

const SAMPLE_YAML = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web-app
  namespace: default
spec:
  replicas: 2
  template:
    spec:
      containers:
        - name: web
          image: nginx:1.27-alpine`;

const namespace = ref('default');
const manifest = ref(SAMPLE_YAML);
const submitting = ref(false);
const errorMessage = ref<string | null>(null);

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open && !submitting.value) {
    event.preventDefault();
    emit('close');
  }
}

watch(
  () => props.open,
  (isOpen) => {
    if (isOpen) {
      namespace.value =
        props.defaultNamespace && props.defaultNamespace !== 'all'
          ? props.defaultNamespace
          : 'default';
      errorMessage.value = null;
      window.addEventListener('keydown', onKeydown);
    } else {
      window.removeEventListener('keydown', onKeydown);
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown);
});

async function submitApply(): Promise<void> {
  if (!manifest.value.trim() || submitting.value) return;
  submitting.value = true;
  errorMessage.value = null;
  try {
    await applyK8sManifest({
      manifest: manifest.value,
      namespace: namespace.value.trim() || 'default',
      cluster_id: props.clusterId,
    });
    emit('applied');
    emit('close');
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to apply Kubernetes manifest.';
  } finally {
    submitting.value = false;
  }
}
</script>

<template>
  <Teleport to="body">
    <div v-if="open" class="modal-backdrop" @click.self="!submitting && emit('close')">
      <section class="modal-dialog apply-dialog" role="dialog" aria-modal="true" :aria-labelledby="titleId">
        <header class="modal-head">
          <h2 :id="titleId" class="modal-title">Deploy Kubernetes Manifest</h2>
          <button type="button" class="btn btn-ghost btn-xs" aria-label="Close modal" @click="emit('close')">
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <p class="policy-note">
          Phase-1 allowlisted kinds: <strong class="font-mono">Deployment | Service | ConfigMap</strong>.
          Privileged pods, hostNetwork, and hostPath volumes are rejected by policy.
        </p>

        <div v-if="errorMessage" class="alert-banner modal-alert" role="alert">
          <BaseIcon name="alert-circle" :size="16" />
          <span>{{ errorMessage }}</span>
        </div>

        <form class="apply-form" @submit.prevent="submitApply">
          <div class="field-group">
            <label :for="nsInputId" class="field-label">Default Namespace</label>
            <input :id="nsInputId" v-model="namespace" type="text" class="input input-sm font-mono" required />
          </div>

          <div class="field-group">
            <label :for="manifestId" class="field-label">YAML or JSON Manifest</label>
            <textarea
              :id="manifestId"
              v-model="manifest"
              rows="11"
              class="input yaml-area font-mono"
              required
            />
          </div>

          <div class="modal-actions">
            <button type="button" class="btn btn-secondary" :disabled="submitting" @click="emit('close')">
              Cancel
            </button>
            <button type="submit" class="btn btn-primary" :disabled="submitting || !manifest.trim()">
              <span v-if="submitting" class="spinner" aria-hidden="true" />
              <span>Apply Manifest</span>
            </button>
          </div>
        </form>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.apply-dialog { width: min(640px, 95vw); }
.modal-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.policy-note { margin-top: 8px; font-size: var(--text-caption); color: var(--text-secondary); }
.modal-alert { margin-top: 10px; }
.apply-form { margin-top: 12px; display: flex; flex-direction: column; gap: 12px; }
.yaml-area { height: auto; padding: 10px; font-size: 12px; line-height: 1.45; resize: vertical; }
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; }
</style>
