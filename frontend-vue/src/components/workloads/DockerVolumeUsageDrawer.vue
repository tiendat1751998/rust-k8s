<script setup lang="ts">
import { onUnmounted, ref, watch } from 'vue';
import { inspectDockerVolumeUsage, type DockerVolumeUsageDto } from '@/api/dockerOps';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import { formatBytes, isAbortError } from '@/utils/format';

const props = defineProps<{
  open: boolean;
  volumeName: string;
  nodeId: string;
  nodeLabel?: string;
}>();

const emit = defineEmits<{ close: [] }>();

const auth = useAuthStore();
const loading = ref(false);
const errorMessage = ref<string | null>(null);
const usage = ref<DockerVolumeUsageDto | null>(null);

let controller: AbortController | null = null;

async function loadUsage(): Promise<void> {
  if (!props.open || !props.volumeName) return;
  controller?.abort();
  const ctrl = new AbortController();
  controller = ctrl;
  loading.value = true;
  errorMessage.value = null;
  try {
    const res = await inspectDockerVolumeUsage(props.volumeName, props.nodeId || undefined, ctrl.signal);
    if (controller !== ctrl || ctrl.signal.aborted) return;
    usage.value = res.data;
  } catch (err) {
    if (isAbortError(err) || controller !== ctrl) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to inspect volume usage.';
  } finally {
    if (controller === ctrl) {
      controller = null;
      loading.value = false;
    }
  }
}

watch(
  [() => props.open, () => props.volumeName, () => props.nodeId],
  ([isOpen]) => {
    if (isOpen && props.volumeName) {
      usage.value = null;
      void loadUsage();
    } else {
      controller?.abort();
    }
  },
  { immediate: true },
);

watch(
  () => auth.workspaceId,
  () => {
    controller?.abort();
  },
);

onUnmounted(() => {
  controller?.abort();
});
</script>

<template>
  <SlideOverDrawer
    :open="open"
    :title="`Volume Usage · ${volumeName}`"
    :subtitle="nodeLabel || nodeId || 'Docker Host'"
    width="min(540px, 100vw)"
    @close="emit('close')"
  >
    <div class="usage-body" data-testid="docker-volume-usage-drawer">
      <div class="drawer-toolbar">
        <span class="sub-copy font-mono">Disk footprint &amp; container references</span>
        <button
          type="button"
          class="btn btn-secondary btn-xs"
          data-testid="volume-usage-refresh-btn"
          :disabled="loading"
          @click="loadUsage"
        >
          <span v-if="loading" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="refresh" :size="13" />
          <span>Refresh</span>
        </button>
      </div>

      <div v-if="errorMessage" class="alert-banner" role="alert" data-testid="volume-usage-error">
        <BaseIcon name="alert-circle" :size="15" />
        <span class="flex-1">{{ errorMessage }}</span>
        <button type="button" class="btn btn-secondary btn-xs" @click="loadUsage">Retry</button>
      </div>

      <div v-if="loading && !usage" class="skeleton-stack" aria-busy="true">
        <USkeleton class="h-16 w-full" />
        <USkeleton class="h-24 w-full" />
      </div>

      <template v-else-if="usage">
        <dl class="kv-grid font-mono">
          <div class="kv-card">
            <dt>Disk Size</dt>
            <dd data-testid="volume-usage-size">
              {{ usage.size_bytes !== null && usage.size_bytes !== undefined ? formatBytes(usage.size_bytes) : 'Unknown' }}
            </dd>
          </div>
          <div class="kv-card">
            <dt>Active Refs</dt>
            <dd data-testid="volume-usage-refcount">{{ usage.ref_count }}</dd>
          </div>
          <div class="kv-card">
            <dt>Driver</dt>
            <dd>{{ usage.driver }}</dd>
          </div>
          <div class="kv-card kv-wide">
            <dt>Mountpoint</dt>
            <dd class="break-all">{{ usage.mountpoint }}</dd>
          </div>
        </dl>

        <section class="detail-section">
          <h3 class="section-title">Attached Containers ({{ usage.used_by_containers.length }})</h3>
          <p v-if="usage.used_by_containers.length === 0" class="sub-copy">
            No containers currently mount this volume.
          </p>
          <ul v-else class="chip-list font-mono" data-testid="volume-usage-containers">
            <li v-for="ctr in usage.used_by_containers" :key="ctr" class="badge badge-sky">{{ ctr }}</li>
          </ul>
        </section>

        <section class="detail-section">
          <h3 class="section-title">Labels ({{ Object.keys(usage.labels ?? {}).length }})</h3>
          <p v-if="Object.keys(usage.labels ?? {}).length === 0" class="sub-copy">No volume labels.</p>
          <dl v-else class="labels-list font-mono">
            <div v-for="(val, key) in usage.labels" :key="key" class="label-row">
              <dt>{{ key }}</dt>
              <dd>{{ val }}</dd>
            </div>
          </dl>
        </section>
      </template>
    </div>
  </SlideOverDrawer>
</template>

<style scoped>
.usage-body { display: flex; flex-direction: column; gap: 14px; }
.drawer-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.sub-copy { font-size: 12px; color: var(--text-muted); margin: 0; }
.skeleton-stack { display: flex; flex-direction: column; gap: 10px; }
.kv-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px; margin: 0; }
.kv-card { padding: 10px 12px; border-radius: var(--rounded-md); border: 1px solid var(--color-border-subtle); background: var(--surface-1); }
.kv-wide { grid-column: 1 / -1; }
.kv-card dt { font-size: 11px; color: var(--text-muted); }
.kv-card dd { margin: 4px 0 0; font-size: 13px; font-weight: 600; color: var(--text-primary); }
.break-all { word-break: break-all; }
.detail-section { display: flex; flex-direction: column; gap: 8px; }
.section-title { margin: 0; font-size: var(--text-caption); font-weight: 600; color: var(--text-secondary); }
.chip-list { margin: 0; padding: 0; list-style: none; display: flex; flex-wrap: wrap; gap: 6px; }
.labels-list { margin: 0; display: flex; flex-direction: column; gap: 6px; font-size: 11px; }
.label-row { display: flex; justify-content: space-between; gap: 8px; padding: 6px 8px; border-radius: var(--rounded-sm); background: var(--surface-1); border: 1px solid var(--color-border-subtle); }
.label-row dt { color: var(--text-muted); word-break: break-all; }
.label-row dd { margin: 0; color: var(--text-primary); word-break: break-all; text-align: right; }
@media (max-width: 639.98px) { .kv-grid { grid-template-columns: minmax(0, 1fr); } }
</style>
