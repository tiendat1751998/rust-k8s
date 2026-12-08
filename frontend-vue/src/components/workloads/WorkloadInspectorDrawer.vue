<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import {
  inspectWorkload,
  streamPodLogsSse,
  type WorkloadDetail,
  type WorkloadSummary,
} from '@/api/workloads';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import { runtimeLabel, workloadKindLabel } from '@/utils/format';

const props = defineProps<{
  open: boolean;
  workload: WorkloadSummary | null;
  clusterId?: string;
}>();

const emit = defineEmits<{
  close: [];
}>();

type DrawerTab = 'overview' | 'env' | 'manifest' | 'events' | 'pod_logs';

const activeTab = ref<DrawerTab>('overview');
const loading = ref(false);
const error = ref<string | null>(null);
const detail = ref<WorkloadDetail | null>(null);
const podLogLines = ref<string[]>([]);
const podLogsError = ref<string | null>(null);

let inspectAbort: AbortController | null = null;
let sseAbort: AbortController | null = null;

const isPod = computed(
  () => props.workload?.runtime === 'k8s' && props.workload?.kind === 'pod',
);

const drawerTabs = computed(() => {
  const base: { id: DrawerTab; label: string }[] = [
    { id: 'overview', label: 'Overview' },
    { id: 'env', label: 'Env (Masked)' },
    { id: 'manifest', label: 'Manifest' },
    { id: 'events', label: 'Events' },
  ];
  if (isPod.value) {
    base.push({ id: 'pod_logs', label: 'Pod SSE Logs' });
  }
  return base;
});

function stopSse(): void {
  sseAbort?.abort();
  sseAbort = null;
}

async function loadDetail(): Promise<void> {
  if (!props.open || !props.workload) return;
  inspectAbort?.abort();
  inspectAbort = new AbortController();
  loading.value = true;
  error.value = null;
  try {
    const res = await inspectWorkload(props.workload, props.clusterId, inspectAbort.signal);
    detail.value = res.data;
  } catch (err) {
    if ((err as { name?: string }).name === 'AbortError') return;
    error.value = err instanceof Error ? err.message : 'Failed to inspect workload.';
  } finally {
    loading.value = false;
  }
}

async function startPodSse(): Promise<void> {
  stopSse();
  if (!props.workload || !isPod.value) return;
  podLogLines.value = [];
  podLogsError.value = null;
  sseAbort = new AbortController();
  try {
    await streamPodLogsSse(
      {
        namespace: props.workload.namespace || 'default',
        pod: props.workload.name,
        clusterId: props.clusterId,
      },
      (line) => {
        podLogLines.value = [...podLogLines.value.slice(-499), line];
      },
      sseAbort.signal,
    );
  } catch (err) {
    if ((err as { name?: string }).name === 'AbortError') return;
    podLogsError.value = err instanceof Error ? err.message : 'Pod log stream interrupted.';
  }
}

watch(
  [() => props.open, () => props.workload?.id],
  ([isOpen]) => {
    stopSse();
    if (isOpen && props.workload) {
      activeTab.value = 'overview';
      detail.value = null;
      void loadDetail();
    } else {
      inspectAbort?.abort();
    }
  },
  { immediate: true },
);

watch(activeTab, (tab) => {
  if (tab === 'pod_logs' && props.open && isPod.value) {
    void startPodSse();
  } else {
    stopSse();
  }
});

onUnmounted(() => {
  inspectAbort?.abort();
  stopSse();
});
</script>

<template>
  <SlideOverDrawer
    :open="open"
    :title="workload ? workload.name : 'Workload Inspector'"
    :subtitle="workload ? `${runtimeLabel(workload.runtime)} · ${workloadKindLabel(workload.kind)}` : undefined"
    @close="stopSse(); emit('close')"
  >
    <div v-if="workload" class="insp-stack">
      <div class="underline-tabs" role="tablist">
        <button
          v-for="t in drawerTabs"
          :key="t.id"
          type="button"
          role="tab"
          class="underline-tab"
          :aria-selected="activeTab === t.id"
          @click="activeTab = t.id"
        >
          {{ t.label }}
        </button>
      </div>

      <div v-if="error" class="alert-banner" role="alert">
        <span>{{ error }}</span>
      </div>

      <div v-else-if="loading && !detail" class="loading-copy">Loading masked workload spec...</div>

      <template v-else-if="activeTab === 'overview'">
        <dl class="kv-grid">
          <div class="kv-row">
            <dt>ID</dt>
            <dd class="font-mono">
              <span class="inline-flex items-center gap-2">
                <span>{{ workload.id }}</span>
                <CopyButton :value="workload.id" size="xs" aria-label="Copy workload ID" />
              </span>
            </dd>
          </div>
          <div class="kv-row"><dt>Status</dt><dd><StatusDot :status="detail?.status ?? workload.status" /></dd></div>
          <div class="kv-row"><dt>Namespace</dt><dd class="font-mono">{{ workload.namespace ?? '--' }}</dd></div>
          <div class="kv-row"><dt>Node</dt><dd class="font-mono">{{ workload.node_name ?? '--' }}</dd></div>
          <div class="kv-row"><dt>Image</dt><dd class="font-mono">{{ workload.image ?? '--' }}</dd></div>
        </dl>
      </template>

      <template v-else-if="activeTab === 'env'">
        <p v-if="!detail || detail.env.length === 0" class="muted-note">No environment variables exposed.</p>
        <ul v-else class="env-list font-mono">
          <li v-for="(line, idx) in detail.env" :key="idx" class="env-row">{{ line }}</li>
        </ul>
      </template>

      <template v-else-if="activeTab === 'manifest'">
        <pre class="json-pre font-mono">{{ JSON.stringify(detail?.masked_manifest ?? {}, null, 2) }}</pre>
      </template>

      <template v-else-if="activeTab === 'events'">
        <p v-if="!detail || detail.events.length === 0" class="muted-note">No recent Kubernetes events.</p>
        <pre v-else class="json-pre font-mono">{{ JSON.stringify(detail.events, null, 2) }}</pre>
      </template>

      <template v-else-if="activeTab === 'pod_logs'">
        <div v-if="podLogsError" class="alert-banner" role="alert"><span>{{ podLogsError }}</span></div>
        <pre class="json-pre font-mono">{{ podLogLines.join('\n') || 'Connecting to Pod SSE log stream...' }}</pre>
      </template>
    </div>

    <template v-if="workload" #footer>
      <router-link
        :to="{
          path: '/logs',
          query: {
            ...(workload.node_id ? { node: workload.node_id } : {}),
            app: workload.name,
            ...(workload.namespace ? { namespace: workload.namespace } : {}),
          },
        }"
        class="btn btn-primary"
      >
        Open in Log Stream
      </router-link>
    </template>
  </SlideOverDrawer>
</template>

<style scoped>
.insp-stack { display: flex; flex-direction: column; gap: 16px; }
.loading-copy, .muted-note { font-size: var(--text-caption); color: var(--text-muted); }
.kv-grid { margin: 0; display: flex; flex-direction: column; gap: 8px; }
.kv-row { display: flex; justify-content: space-between; gap: 12px; padding-bottom: 8px; border-bottom: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.kv-row dt { color: var(--text-muted); }
.kv-row dd { margin: 0; word-break: break-all; text-align: right; }
.env-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 4px; font-size: 12px; }
.env-row { padding: 8px; background-color: var(--bg-terminal); border: 1px solid var(--color-border-subtle); border-radius: var(--rounded-sm); word-break: break-all; }
.json-pre {
  margin: 0;
  padding: 12px;
  border-radius: var(--rounded-md);
  background-color: var(--bg-terminal);
  border: 1px solid var(--color-border-subtle);
  font-size: 12px;
  max-height: 460px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-word;
}
</style>
