<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import { scaleWorkload, type WorkloadSummary } from '@/api/workloads';
import BaseIcon from '@/components/common/BaseIcon.vue';
import { runtimeLabel } from '@/utils/format';

const props = defineProps<{
  open: boolean;
  workload: WorkloadSummary | null;
  clusterId?: string;
}>();

const emit = defineEmits<{
  close: [];
  scaled: [replicas: number];
}>();

const titleId = `scale-title-${useId()}`;
const replicasInputId = `scale-rep-${useId()}`;

const replicasRaw = ref<string | number>('1');
const submitting = ref(false);
const errorMessage = ref<string | null>(null);

const parsedReplicas = computed(() => {
  const raw = String(replicasRaw.value).trim();
  if (raw === '') return Number.NaN;
  const num = Number(raw);
  return Number.isInteger(num) ? num : Number.NaN;
});

const validationError = computed(() => {
  if (String(replicasRaw.value).trim() === '') return 'Replica count is required.';
  if (!Number.isInteger(parsedReplicas.value) || parsedReplicas.value < 0 || parsedReplicas.value > 500) {
    return 'Replicas must be an integer between 0 and 500.';
  }
  return null;
});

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
      replicasRaw.value = String(props.workload?.replicas_desired ?? 1);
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

async function submitScale(): Promise<void> {
  if (!props.workload || validationError.value || submitting.value) return;
  submitting.value = true;
  errorMessage.value = null;
  try {
    await scaleWorkload(props.workload, parsedReplicas.value, props.clusterId);
    emit('scaled', parsedReplicas.value);
    emit('close');
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to scale workload.';
  } finally {
    submitting.value = false;
  }
}
</script>

<template>
  <Teleport to="body">
    <div v-if="open && workload" class="modal-backdrop" @click.self="!submitting && emit('close')">
      <section class="modal-dialog" role="dialog" aria-modal="true" :aria-labelledby="titleId">
        <header class="modal-head">
          <h2 :id="titleId" class="modal-title">Scale Workload</h2>
          <button type="button" class="btn btn-ghost icon-btn" aria-label="Close modal" @click="emit('close')">
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <p class="modal-sub font-mono">
          {{ runtimeLabel(workload.runtime) }} · {{ workload.namespace ? `${workload.namespace}/` : '' }}{{ workload.name }}
        </p>

        <div v-if="errorMessage" class="alert-banner modal-alert" role="alert">
          <BaseIcon name="alert-circle" :size="16" />
          <span>{{ errorMessage }}</span>
        </div>

        <form class="scale-form" @submit.prevent="submitScale">
          <div class="field-group">
            <label :for="replicasInputId" class="field-label">Desired Replicas (0–500)</label>
            <input
              :id="replicasInputId"
              v-model="replicasRaw"
              type="number"
              min="0"
              max="500"
              step="1"
              class="input font-mono"
              :aria-invalid="Boolean(validationError)"
              :disabled="submitting"
            />
            <span v-if="validationError" class="field-err">{{ validationError }}</span>
          </div>

          <div class="modal-actions">
            <button type="button" class="btn btn-secondary" :disabled="submitting" @click="emit('close')">
              Cancel
            </button>
            <button type="submit" class="btn btn-primary" :disabled="submitting || Boolean(validationError)">
              <span v-if="submitting" class="spinner" aria-hidden="true" />
              <span>Apply Scale</span>
            </button>
          </div>
        </form>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.modal-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.modal-sub { margin-top: 8px; font-size: var(--text-caption); color: var(--text-muted); }
.modal-alert { margin-top: 12px; }
.scale-form { margin-top: 16px; display: flex; flex-direction: column; gap: 16px; }
.field-err { font-size: var(--text-caption); color: var(--color-status-offline); }
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
</style>
