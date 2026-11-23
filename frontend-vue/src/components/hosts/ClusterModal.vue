<script setup lang="ts">
import { onUnmounted, ref, useId, watch } from 'vue';
import { createCluster, type ClusterKind } from '@/api/hosts';
import BaseIcon from '@/components/common/BaseIcon.vue';

const props = defineProps<{
  open: boolean;
}>();

const emit = defineEmits<{
  close: [];
  created: [];
}>();

const titleId = `cluster-title-${useId()}`;
const nameId = `cluster-name-${useId()}`;
const kindId = `cluster-kind-${useId()}`;
const endpointId = `cluster-ep-${useId()}`;
const kubeconfigId = `cluster-kc-${useId()}`;
const tokenId = `cluster-tok-${useId()}`;

const name = ref('');
const kind = ref<ClusterKind>('kubernetes');
const apiEndpoint = ref('');
const kubeconfig = ref('');
const bearerToken = ref('');
const submitting = ref(false);
const errorMessage = ref<string | null>(null);

function resetForm(): void {
  name.value = '';
  kind.value = 'kubernetes';
  apiEndpoint.value = '';
  kubeconfig.value = '';
  bearerToken.value = '';
  errorMessage.value = null;
}

function handleClose(): void {
  resetForm();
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
      resetForm();
      window.addEventListener('keydown', onKeydown);
    } else {
      resetForm();
      window.removeEventListener('keydown', onKeydown);
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  resetForm();
  window.removeEventListener('keydown', onKeydown);
});

async function submitCluster(): Promise<void> {
  if (!name.value.trim() || submitting.value) return;
  submitting.value = true;
  errorMessage.value = null;
  try {
    await createCluster({
      name: name.value.trim(),
      kind: kind.value,
      api_endpoint: apiEndpoint.value.trim() || null,
      kubeconfig: kubeconfig.value.trim() || null,
      bearer_token: bearerToken.value.trim() || null,
    });
    resetForm();
    emit('created');
    emit('close');
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to register cluster.';
  } finally {
    submitting.value = false;
  }
}
</script>

<template>
  <Teleport to="body">
    <div v-if="open" class="modal-backdrop" @click.self="!submitting && handleClose()">
      <section class="modal-dialog cluster-dialog" role="dialog" aria-modal="true" :aria-labelledby="titleId">
        <header class="modal-head">
          <h2 :id="titleId" class="modal-title">Register Kubernetes or Swarm Cluster</h2>
          <button type="button" class="btn btn-ghost btn-xs" aria-label="Close modal" @click="handleClose">
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div v-if="errorMessage" class="alert-banner modal-alert" role="alert">
          <BaseIcon name="alert-circle" :size="16" />
          <span>{{ errorMessage }}</span>
        </div>

        <form class="cluster-form" @submit.prevent="submitCluster">
          <div class="field-group">
            <label :for="nameId" class="field-label">Cluster Name</label>
            <input :id="nameId" v-model="name" type="text" class="input" placeholder="prod-lan-k8s" required />
          </div>

          <div class="field-group">
            <label :for="kindId" class="field-label">Cluster Kind</label>
            <select :id="kindId" v-model="kind" class="select">
              <option value="kubernetes">Kubernetes (:6443 Direct LAN)</option>
              <option value="docker_swarm">Docker Swarm (via Edge Agent)</option>
            </select>
          </div>

          <div class="field-group">
            <label :for="endpointId" class="field-label">API Endpoint (Optional if in kubeconfig)</label>
            <input
              :id="endpointId"
              v-model="apiEndpoint"
              type="url"
              class="input font-mono"
              placeholder="https://10.0.0.10:6443"
            />
          </div>

          <template v-if="kind === 'kubernetes'">
            <div class="field-group">
              <label :for="kubeconfigId" class="field-label">Kubeconfig YAML (Encrypted AES-256-GCM at rest)</label>
              <textarea
                :id="kubeconfigId"
                v-model="kubeconfig"
                rows="4"
                class="input textarea-field font-mono"
                placeholder="Paste kubeconfig YAML (or supply Bearer Token below)"
              />
            </div>

            <div class="field-group">
              <label :for="tokenId" class="field-label">ServiceAccount Bearer Token (Optional)</label>
              <input :id="tokenId" v-model="bearerToken" type="password" class="input font-mono" autocomplete="off" />
            </div>
          </template>

          <div class="modal-actions">
            <button type="button" class="btn btn-secondary" :disabled="submitting" @click="handleClose">
              Cancel
            </button>
            <button type="submit" class="btn btn-primary" :disabled="submitting || !name.trim()">
              <span v-if="submitting" class="spinner" aria-hidden="true" />
              <span>Register Cluster</span>
            </button>
          </div>
        </form>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.cluster-dialog { width: min(520px, 95vw); }
.modal-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.modal-alert { margin-top: 12px; }
.cluster-form { margin-top: 14px; display: flex; flex-direction: column; gap: 12px; }
.textarea-field { height: auto; padding: 8px 10px; resize: vertical; }
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 4px; }
</style>
