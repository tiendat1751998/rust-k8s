<script lang="ts">
export const DRAWER_TAB = {
  OVERVIEW: 'overview',
  ENV: 'env',
  MANIFEST: 'manifest',
  EVENTS: 'events',
  POD_LOGS: 'pod_logs',
} as const;

export type DrawerTab = (typeof DRAWER_TAB)[keyof typeof DRAWER_TAB];
</script>

<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import { isValidContainerExecUser } from '@/api/dockerOps';
import {
  extractRawWorkloadId,
  inspectWorkload,
  streamPodLogsSse,
  WORKLOAD_KIND,
  WORKLOAD_RUNTIME,
  type WorkloadDetail,
  type WorkloadSummary,
} from '@/api/workloads';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import { runtimeLabel, workloadKindLabel } from '@/utils/format';

const props = withDefaults(
  defineProps<{
    open: boolean;
    workload: WorkloadSummary | null;
    clusterId?: string;
    initialContainer?: string;
    initialTab?: DrawerTab;
    isOperatorOrHigher?: boolean;
  }>(),
  {
    clusterId: undefined,
    initialContainer: undefined,
    initialTab: DRAWER_TAB.OVERVIEW,
    isOperatorOrHigher: true,
  },
);

const emit = defineEmits<{
  close: [];
  'open-exec': [workload: WorkloadSummary, container?: string, user?: string];
  'open-docker-logs': [workload: WorkloadSummary, live?: boolean];
  'open-docker-stats': [workload: WorkloadSummary];
}>();

const activeTab = ref<DrawerTab>(DRAWER_TAB.OVERVIEW);
const loading = ref(false);
const error = ref<string | null>(null);
const detail = ref<WorkloadDetail | null>(null);
const podLogLines = ref<string[]>([]);
const podLogsError = ref<string | null>(null);
const podLogsPrevious = ref(false);
const podLogsTimestamps = ref(true);
const selectedContainer = ref<string>('');
const dockerExecUser = ref<string>('');

const dockerExecUserError = computed<string | null>(() => {
  const trimmed = dockerExecUser.value.trim();
  if (!trimmed) return null;
  return isValidContainerExecUser(trimmed)
    ? null
    : 'Invalid --user format (use username or uid[:gid], max 64 chars).';
});

let inspectAbort: AbortController | null = null;
let sseAbort: AbortController | null = null;

const isPod = computed(() => props.workload?.runtime === WORKLOAD_RUNTIME.K8S && props.workload?.kind === WORKLOAD_KIND.POD);
const isDockerContainer = computed(() => props.workload?.runtime === WORKLOAD_RUNTIME.DOCKER);
const canExec = computed(() => Boolean(props.isOperatorOrHigher && props.workload && (isDockerContainer.value || isPod.value)));
const displayWorkloadId = computed<string>(() => {
  if (!props.workload) return '--';
  const raw = extractRawWorkloadId(props.workload);
  if (isDockerContainer.value || props.workload.id.length > 36) {
    return raw.length > 12 ? raw.slice(0, 12) : raw;
  }
  return props.workload.id;
});

const podContainers = computed<string[]>(() => {
  if (!isPod.value) return [];
  const manifest = detail.value?.masked_manifest as { spec?: { containers?: Array<{ name?: unknown }> } } | null | undefined;
  if (!Array.isArray(manifest?.spec?.containers)) return [];
  return manifest.spec.containers.map((c) => (typeof c?.name === 'string' ? c.name.trim() : '')).filter(Boolean);
});

const drawerTabs = computed(() => {
  const base: { id: DrawerTab; label: string }[] = [
    { id: DRAWER_TAB.OVERVIEW, label: 'Overview' },
    { id: DRAWER_TAB.ENV, label: 'Env (Masked)' },
    { id: DRAWER_TAB.MANIFEST, label: 'Manifest' },
    { id: DRAWER_TAB.EVENTS, label: 'Events' },
  ];
  if (isPod.value) {
    base.push({ id: DRAWER_TAB.POD_LOGS, label: 'Pod SSE Logs' });
  }
  return base;
});

let activeSseKey: string | null = null;

function currentSseKey(): string {
  return `${props.workload?.id ?? ''}::${props.clusterId ?? ''}::${selectedContainer.value}::${podLogsPrevious.value}::${podLogsTimestamps.value}`;
}

function stopSse(): void {
  sseAbort?.abort();
  sseAbort = null;
  activeSseKey = null;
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
  activeSseKey = currentSseKey();
  sseAbort = new AbortController();
  try {
    await streamPodLogsSse(
      {
        namespace: props.workload.namespace || 'default',
        pod: props.workload.name,
        clusterId: props.clusterId,
        container: selectedContainer.value || undefined,
        previous: podLogsPrevious.value,
        timestamps: podLogsTimestamps.value,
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

function resolveOpenTab(): DrawerTab {
  if (props.initialTab === DRAWER_TAB.POD_LOGS) {
    return isPod.value ? DRAWER_TAB.POD_LOGS : DRAWER_TAB.OVERVIEW;
  }
  return props.initialTab ?? DRAWER_TAB.OVERVIEW;
}

watch(
  [() => props.open, () => props.workload?.id, () => props.initialTab],
  ([isOpen]) => {
    stopSse();
    if (isOpen && props.workload) {
      const targetTab = resolveOpenTab();
      activeTab.value = targetTab;
      detail.value = null;
      selectedContainer.value = props.initialContainer ?? '';
      dockerExecUser.value = '';
      podLogsPrevious.value = false;
      podLogsTimestamps.value = true;
      void loadDetail();
      if (targetTab === DRAWER_TAB.POD_LOGS && isPod.value) {
        void startPodSse();
      }
    } else {
      inspectAbort?.abort();
    }
  },
  { immediate: true },
);

watch(podContainers, (list) => {
  if (list.length === 0) {
    selectedContainer.value = '';
    return;
  }
  if (!selectedContainer.value || !list.includes(selectedContainer.value)) {
    selectedContainer.value =
      props.initialContainer && list.includes(props.initialContainer)
        ? props.initialContainer
        : list[0];
  }
});

watch(activeTab, (tab) => {
  if (tab === DRAWER_TAB.POD_LOGS && props.open && isPod.value) {
    if (!sseAbort) {
      void startPodSse();
    }
  } else {
    stopSse();
  }
});

watch([selectedContainer, podLogsPrevious, podLogsTimestamps], () => {
  if (activeTab.value === DRAWER_TAB.POD_LOGS && props.open && isPod.value) {
    if (sseAbort && activeSseKey === currentSseKey()) return;
    void startPodSse();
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

      <div v-if="isPod && podContainers.length > 1" class="pod-ctr-row">
        <label class="ctr-label" for="inspector-pod-ctr">Container</label>
        <select
          id="inspector-pod-ctr"
          v-model="selectedContainer"
          class="input input-sm font-mono ctr-select"
          data-testid="inspector-pod-container-select"
        >
          <option v-for="c in podContainers" :key="c" :value="c">{{ c }}</option>
        </select>
      </div>

      <div v-if="error" class="alert-banner" role="alert">
        <span>{{ error }}</span>
      </div>

      <div v-else-if="loading && !detail" class="loading-copy">Loading masked workload spec...</div>

      <template v-else-if="activeTab === DRAWER_TAB.OVERVIEW">
        <dl class="kv-grid">
          <div class="kv-row">
            <dt>ID</dt>
            <dd class="font-mono">
              <span class="inline-flex items-center gap-2">
                <span :title="workload.id" data-testid="inspector-short-id">{{ displayWorkloadId }}</span>
                <CopyButton :value="workload.id" size="xs" aria-label="Copy workload ID" />
              </span>
            </dd>
          </div>
          <div class="kv-row"><dt>Status</dt><dd><StatusDot :status="detail?.status ?? workload.status" /></dd></div>
          <div class="kv-row"><dt>Namespace</dt><dd class="font-mono">{{ workload.namespace ?? '--' }}</dd></div>
          <div class="kv-row"><dt>Node</dt><dd class="font-mono">{{ workload.node_name ?? '--' }}</dd></div>
          <div class="kv-row"><dt>Image</dt><dd class="font-mono">{{ workload.image ?? '--' }}</dd></div>
        </dl>
        <div v-if="isDockerContainer" class="quick-bar">
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            data-testid="inspector-docker-logs-btn"
            @click="emit('open-docker-logs', workload, false)"
          >
            <BaseIcon name="file-text" :size="13" />
            <span>View Container Logs</span>
          </button>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            data-testid="inspector-docker-live-logs-btn"
            @click="emit('open-docker-logs', workload, true)"
          >
            <BaseIcon name="terminal" :size="13" />
            <span>Live Logs (-f)</span>
          </button>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            data-testid="inspector-docker-stats-btn"
            @click="emit('open-docker-stats', workload)"
          >
            <BaseIcon name="activity" :size="13" />
            <span>Live Stats</span>
          </button>
        </div>

        <div v-if="isDockerContainer && canExec" class="exec-user-box">
          <label class="ctr-label" for="inspector-docker-exec-user">
            Exec <code>--user</code> (Optional · Admin required for non-default user)
          </label>
          <input
            id="inspector-docker-exec-user"
            v-model="dockerExecUser"
            type="text"
            class="input input-sm font-mono"
            placeholder="e.g. root or 1000:1000 (leave blank for container default)"
            data-testid="inspector-docker-exec-user-input"
          />
          <span v-if="dockerExecUserError" class="exec-user-err" role="alert">{{ dockerExecUserError }}</span>
        </div>
      </template>

      <template v-else-if="activeTab === DRAWER_TAB.ENV">
        <p v-if="!detail || detail.env.length === 0" class="muted-note">No environment variables exposed.</p>
        <ul v-else class="env-list font-mono">
          <li v-for="(line, idx) in detail.env" :key="idx" class="env-row">{{ line }}</li>
        </ul>
      </template>

      <template v-else-if="activeTab === DRAWER_TAB.MANIFEST">
        <pre class="json-pre font-mono">{{ JSON.stringify(detail?.masked_manifest ?? {}, null, 2) }}</pre>
      </template>

      <template v-else-if="activeTab === DRAWER_TAB.EVENTS">
        <p v-if="!detail || detail.events.length === 0" class="muted-note">
          {{
            isDockerContainer
              ? 'Container events are not available for Docker runtimes.'
              : 'No recent Kubernetes events.'
          }}
        </p>
        <pre v-else class="json-pre font-mono">{{ JSON.stringify(detail.events, null, 2) }}</pre>
      </template>

      <template v-else-if="activeTab === DRAWER_TAB.POD_LOGS">
        <div class="pod-logs-toolbar" data-testid="inspector-pod-logs-controls">
          <label class="pod-log-toggle">
            <input
              v-model="podLogsPrevious"
              type="checkbox"
              class="ui-switch"
              data-testid="inspector-pod-logs-previous-toggle"
            />
            <span>Previous Container</span>
          </label>
          <label class="pod-log-toggle">
            <input
              v-model="podLogsTimestamps"
              type="checkbox"
              class="ui-switch"
              data-testid="inspector-pod-logs-timestamps-toggle"
            />
            <span>Timestamps</span>
          </label>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            data-testid="inspector-pod-logs-restart-btn"
            @click="startPodSse"
          >
            <BaseIcon name="refresh" :size="12" />
            <span>Reload</span>
          </button>
        </div>
        <div v-if="podLogsError" class="alert-banner" role="alert"><span>{{ podLogsError }}</span></div>
        <pre class="json-pre font-mono" data-testid="inspector-pod-logs-output">{{ podLogLines.join('\n') || 'Connecting to Pod SSE log stream...' }}</pre>
      </template>
    </div>

    <template v-if="workload" #footer>
      <button
        v-if="canExec"
        type="button"
        class="btn btn-secondary"
        data-testid="inspector-open-exec-btn"
        :disabled="Boolean(isDockerContainer && dockerExecUserError)"
        @click="emit('open-exec', workload, selectedContainer || undefined, isDockerContainer && dockerExecUser.trim() ? dockerExecUser.trim() : undefined)"
      >
        <BaseIcon name="terminal" :size="14" />
        <span>Open Terminal (Exec)</span>
      </button>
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
.pod-ctr-row { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
.ctr-label { font-size: var(--text-caption); color: var(--text-muted); font-weight: 500; }
.ctr-select { width: 220px; }
.quick-bar { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.exec-user-box { display: flex; flex-direction: column; gap: 6px; padding: 10px 12px; border-radius: var(--rounded-md); border: 1px solid var(--color-border-subtle); background: var(--surface-1); }
.exec-user-err { font-size: 11px; color: var(--color-status-offline); }
.pod-logs-toolbar { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; padding: 8px 10px; border-radius: var(--rounded-md); border: 1px solid var(--color-border-subtle); background: var(--surface-1); }
.pod-log-toggle { display: inline-flex; align-items: center; gap: 6px; font-size: 12px; color: var(--text-secondary); cursor: pointer; }
.loading-copy, .muted-note { font-size: var(--text-caption); color: var(--text-muted); }
.kv-grid { margin: 0; display: flex; flex-direction: column; gap: 8px; }
.kv-row { display: flex; justify-content: space-between; gap: 12px; padding-bottom: 8px; border-bottom: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.kv-row dt { color: var(--text-muted); }
.kv-row dd { margin: 0; word-break: break-all; text-align: right; }
.env-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 4px; font-size: 12px; }
.env-row { padding: 8px; background-color: var(--bg-terminal); border: 1px solid var(--color-border-subtle); border-radius: var(--rounded-sm); word-break: break-all; }
.json-pre { margin: 0; padding: 12px; border-radius: var(--rounded-md); background-color: var(--bg-terminal); border: 1px solid var(--color-border-subtle); font-size: 12px; max-height: 460px; overflow: auto; white-space: pre-wrap; word-break: break-word; }
</style>
