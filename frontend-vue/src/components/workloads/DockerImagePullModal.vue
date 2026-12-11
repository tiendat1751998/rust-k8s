<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import {
  buildDockerImagePullStreamUrl,
  pullDockerImage,
  type DockerImageDto,
} from '@/api/workloads';
import type { ContainerRegistryDto } from '@/api/registries';
import { SSE_STREAM_STATE, useSseStream } from '@/composables/useSseStream';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import LiveStreamTerminal from '@/components/common/LiveStreamTerminal.vue';
import { formatBytes } from '@/utils/format';
import { MODAL_SELECT_UI } from '@/utils/selectUi';

const PUBLIC_REG_SENTINEL = '__public__';
const modalSelectUi = { ...MODAL_SELECT_UI };

const props = defineProps<{
  open: boolean;
  nodeId: string;
  registries: ContainerRegistryDto[];
}>();

const emit = defineEmits<{
  close: [];
  pulled: [imageLabel: string];
}>();

const auth = useAuthStore();
const uid = useId();
const pullTitleId = `pull-t-${uid}`;
const pullImgId = `pull-img-${uid}`;
const pullRegId = `pull-reg-${uid}`;

const pullImageRef = ref('');
const pullRegistryId = ref(PUBLIC_REG_SENTINEL);
const pullSubmitting = ref(false);
const pullError = ref<string | null>(null);

const sse = useSseStream();

const pullImageErr = computed(() => {
  const trimmed = pullImageRef.value.trim();
  if (!trimmed) return 'Image reference is required (e.g. nginx:1.27-alpine).';
  if (trimmed.length > 512) return 'Image reference must be <= 512 characters.';
  return null;
});

const registryItems = computed(() => [
  { value: PUBLIC_REG_SENTINEL, label: 'None (Public Registry)' },
  ...props.registries.map((r) => ({
    value: r.id,
    label: `${r.name} (${r.server_address})`,
  })),
]);

const progressPercent = computed<number | null>(() => {
  const p = sse.progress.value;
  if (!p || !p.total || p.total <= 0) return null;
  return Math.min(100, Math.max(0, Math.round((p.current / p.total) * 100)));
});

const showLivePane = computed(() => {
  const st = sse.state.value;
  return (
    st === SSE_STREAM_STATE.CONNECTING ||
    st === SSE_STREAM_STATE.STREAMING ||
    sse.lines.value.length > 0 ||
    sse.progress.value !== null
  );
});

function extractImageLabel(summary: unknown, fallbackRef: string): string {
  if (summary && typeof summary === 'object') {
    const rec = summary as Partial<DockerImageDto>;
    if (Array.isArray(rec.repo_tags) && typeof rec.repo_tags[0] === 'string' && rec.repo_tags[0].trim()) {
      return rec.repo_tags[0].trim();
    }
  }
  return fallbackRef;
}

function extractFallbackDto(payload: unknown): Partial<DockerImageDto> | null {
  if (!payload || typeof payload !== 'object') return null;
  const wrapped = (payload as { data?: unknown }).data;
  if (!wrapped || typeof wrapped !== 'object') return null;
  const candidate = wrapped as Partial<DockerImageDto>;
  return typeof candidate.id === 'string' ? candidate : null;
}

async function submitPullImage(): Promise<void> {
  if (!props.nodeId || pullImageErr.value || pullSubmitting.value) return;
  const cleanRef = pullImageRef.value.trim();
  const body = {
    node_id: props.nodeId,
    image: cleanRef,
    registry_id: pullRegistryId.value === PUBLIC_REG_SENTINEL ? null : pullRegistryId.value || null,
  };

  pullSubmitting.value = true;
  pullError.value = null;

  try {
    const outcome = await sse.start({
      url: buildDockerImagePullStreamUrl(),
      method: 'POST',
      body,
      allowFallback: true,
    });

    if (outcome.status === SSE_STREAM_STATE.DONE) {
      if (outcome.done && outcome.done.exit_code !== 0) {
        pullError.value = `Docker image pull failed (exit code ${outcome.done.exit_code}).`;
        return;
      }
      const label = extractImageLabel(outcome.done?.summary_json, cleanRef);
      emit('pulled', label);
      emit('close');
      return;
    }

    if (outcome.status === SSE_STREAM_STATE.FALLBACK) {
      const existingDto = extractFallbackDto(outcome.jsonPayload);
      if (existingDto) {
        emit('pulled', extractImageLabel(existingDto, cleanRef));
        emit('close');
        return;
      }
      const res = await pullDockerImage(body);
      emit('pulled', res.data.repo_tags[0] ?? cleanRef);
      emit('close');
      return;
    }

    if (outcome.status === SSE_STREAM_STATE.CANCELLED) {
      pullError.value = 'Image pull cancelled by operator.';
      return;
    }

    pullError.value = outcome.message || 'Failed to pull Docker image.';
  } catch (err) {
    pullError.value = err instanceof Error ? err.message : 'Failed to pull Docker image.';
  } finally {
    pullSubmitting.value = false;
  }
}

function cancelActivePull(): void {
  sse.stop();
}

function handleClose(): void {
  if (pullSubmitting.value) return;
  sse.reset();
  pullError.value = null;
  emit('close');
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open && !pullSubmitting.value) {
    event.preventDefault();
    handleClose();
  }
}

watch(
  () => props.open,
  (isOpen) => {
    if (isOpen) {
      pullImageRef.value = '';
      pullRegistryId.value = PUBLIC_REG_SENTINEL;
      pullError.value = null;
      sse.reset();
      window.addEventListener('keydown', onKeydown);
    } else {
      window.removeEventListener('keydown', onKeydown);
      sse.stop();
    }
  },
  { immediate: true },
);

watch(
  () => auth.workspaceId,
  () => {
    sse.stop();
  },
);

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown);
  sse.stop();
});
</script>

<template>
  <Teleport to="body">
    <div v-if="open" class="modal-backdrop" @click.self="handleClose">
      <section class="modal-dialog pull-dialog" role="dialog" aria-modal="true" :aria-labelledby="pullTitleId">
        <header class="modal-head">
          <h2 :id="pullTitleId" class="modal-title">Pull Docker Image</h2>
          <button
            type="button"
            class="btn btn-ghost icon-btn"
            aria-label="Close modal"
            :disabled="pullSubmitting"
            @click="handleClose"
          >
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div v-if="pullError" class="alert-banner modal-alert" role="alert" data-testid="pull-image-error">
          <BaseIcon name="alert-circle" :size="16" />
          <span>{{ pullError }}</span>
        </div>

        <form class="pull-form" data-testid="pull-image-form" @submit.prevent="submitPullImage">
          <div class="field-group">
            <label :for="pullImgId" class="field-label">Image Reference</label>
            <input
              :id="pullImgId"
              v-model="pullImageRef"
              data-testid="pull-image-ref-input"
              type="text"
              class="input font-mono"
              placeholder="nginx:1.27-alpine"
              :disabled="pullSubmitting"
              required
            />
            <span v-if="pullImageErr" class="field-err">{{ pullImageErr }}</span>
          </div>

          <div class="field-group">
            <span class="field-label">Private Registry</span>
            <USelectMenu
              :id="pullRegId"
              v-model="pullRegistryId"
              :items="registryItems"
              value-key="value"
              label-key="label"
              :search-input="false"
              size="sm"
              color="neutral"
              variant="outline"
              data-testid="pull-image-registry-select"
              aria-label="Private Registry"
              :disabled="pullSubmitting"
              :ui="modalSelectUi"
            />
          </div>

          <div v-if="sse.currentPhase.value || sse.progress.value" class="progress-panel" data-testid="pull-image-progress-panel">
            <div class="progress-meta font-mono">
              <span>{{ sse.progress.value?.label || sse.phaseMessage.value || 'Pulling image layers...' }}</span>
              <span v-if="sse.progress.value">
                {{ formatBytes(sse.progress.value.current) }}
                <template v-if="sse.progress.value.total"> / {{ formatBytes(sse.progress.value.total) }} ({{ progressPercent }}%)</template>
              </span>
            </div>
            <progress
              class="pull-progress"
              data-testid="pull-image-progress-bar"
              :value="progressPercent ?? undefined"
              max="100"
            />
          </div>

          <LiveStreamTerminal
            v-if="showLivePane"
            title="Docker Pull Output"
            :state="sse.state.value"
            :lines="sse.lines.value"
            :evicted-lines="sse.evictedLines.value"
            :auto-scroll="sse.autoScroll.value"
            :error-message="sse.errorMessage.value"
            empty-text="Connecting to Docker daemon..."
            max-height-class="sm"
            test-id="pull-image-live-terminal"
            @toggle-auto-scroll="sse.toggleAutoScroll()"
          />

          <div class="modal-actions">
            <button
              v-if="pullSubmitting && sse.isStreaming.value"
              type="button"
              class="btn btn-danger"
              data-testid="pull-image-cancel-btn"
              @click="cancelActivePull"
            >
              Cancel Pull
            </button>
            <button type="button" class="btn btn-secondary" :disabled="pullSubmitting" @click="handleClose">
              Cancel
            </button>
            <button type="submit" class="btn btn-primary" :disabled="pullSubmitting || Boolean(pullImageErr)">
              <span v-if="pullSubmitting" class="spinner" aria-hidden="true" />
              <span>{{ pullSubmitting ? 'Pulling...' : 'Pull Image' }}</span>
            </button>
          </div>
        </form>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.pull-dialog {
  width: min(580px, 95vw);
  max-height: 90vh;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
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

.pull-form {
  margin-top: 16px;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.progress-panel {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 10px 12px;
  border-radius: var(--rounded-md);
  background-color: var(--surface-1);
  border: 1px solid var(--color-border-subtle);
}

.progress-meta {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  font-size: 11px;
  color: var(--text-secondary);
}

.pull-progress {
  width: 100%;
  height: 8px;
  border: 0;
  border-radius: var(--rounded-sm);
  background-color: var(--bg-meter-track);
  accent-color: var(--color-primary);
  overflow: hidden;
}

.pull-progress::-webkit-progress-bar {
  background-color: var(--bg-meter-track);
  border-radius: var(--rounded-sm);
}

.pull-progress::-webkit-progress-value {
  background: var(--fill-meter-sky);
  border-radius: var(--rounded-sm);
}

.field-err {
  font-size: var(--text-caption);
  color: var(--color-status-offline);
}

.modal-actions {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
  flex-wrap: wrap;
}

@media (max-width: 767.98px) {
  .modal-actions .btn {
    min-height: 44px;
  }
}
</style>
