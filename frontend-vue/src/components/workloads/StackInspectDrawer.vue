<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import {
  getDockerStack,
  isStructuredStackSpec,
  stackHasBindMounts,
  type DockerStackDto,
  type DockerStackInspectReport,
} from '@/api/workloads';
import BaseIcon from '@/components/common/BaseIcon.vue';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import {
  capitalizeLabel,
  formatRelativeTime,
  formatUtcTimestamp,
  isAbortError,
  truncateDigest,
} from '@/utils/format';

const props = defineProps<{
  open: boolean;
  stack: DockerStackDto | null;
  hostNames: Map<string, string>;
}>();

const emit = defineEmits<{
  close: [];
  updated: [stack: DockerStackDto];
}>();

type DrawerSection = 'services' | 'yaml' | 'spec';

const activeSection = ref<DrawerSection>('services');
const liveLoading = ref(false);
const liveError = ref<string | null>(null);
const liveReport = ref<DockerStackInspectReport | null>(null);
const refreshedStack = ref<DockerStackDto | null>(null);

let controller: AbortController | null = null;
let requestEpoch = 0;

const currentStack = computed(() => refreshedStack.value ?? props.stack);
const nodeLabel = computed(() => {
  const s = currentStack.value;
  if (!s) return '--';
  return props.hostNames.get(s.node_id) ?? s.node_id.slice(0, 8);
});
const hasBindMounts = computed(() => stackHasBindMounts(currentStack.value?.normalized_spec));

const serviceEntries = computed(() => {
  const spec = currentStack.value?.normalized_spec;
  if (!isStructuredStackSpec(spec)) return [];
  return Object.entries(spec.services);
});

const liveByService = computed(() => {
  const m = new Map<string, DockerStackInspectReport['services'][number]>();
  for (const svc of liveReport.value?.services ?? []) {
    m.set(svc.name, svc);
  }
  return m;
});

function stackStatusLabel(status: string): string {
  if (!status) return '--';
  return capitalizeLabel(status);
}

function stackStatusVariant(status: string): 'auto' | 'warning' {
  return status.trim().toLowerCase() === 'reconciling' ? 'warning' : 'auto';
}

async function refreshLiveStatus(): Promise<void> {
  if (!props.open || !props.stack || liveLoading.value) return;
  const targetId = props.stack.id;
  controller?.abort();
  const reqController = new AbortController();
  controller = reqController;
  const epoch = ++requestEpoch;
  liveLoading.value = true;
  liveError.value = null;
  try {
    const res = await getDockerStack(targetId, true, reqController.signal);
    if (epoch !== requestEpoch || reqController.signal.aborted) return;
    refreshedStack.value = res.data;
    liveReport.value = res.data.live ?? null;
    emit('updated', res.data);
  } catch (err) {
    if (isAbortError(err) || epoch !== requestEpoch || reqController.signal.aborted) return;
    liveError.value = err instanceof Error ? err.message : 'Failed to inspect live stack containers.';
  } finally {
    if (epoch === requestEpoch) {
      liveLoading.value = false;
    }
  }
}

watch(
  [() => props.open, () => props.stack?.id],
  ([isOpen]) => {
    requestEpoch += 1;
    controller?.abort();
    controller = null;
    liveLoading.value = false;
    liveError.value = null;
    liveReport.value = null;
    refreshedStack.value = null;
    if (isOpen && props.stack) {
      activeSection.value = 'services';
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  requestEpoch += 1;
  controller?.abort();
});
</script>

<template>
  <SlideOverDrawer
    :open="open"
    :title="currentStack ? currentStack.name : 'Compose Stack'"
    :subtitle="currentStack ? `Node ${nodeLabel} · ${currentStack.services_count} services` : undefined"
    width="min(620px, 100vw)"
    @close="emit('close')"
  >
    <template #header-extra>
      <button
        v-if="currentStack"
        type="button"
        class="btn btn-secondary btn-sm"
        data-testid="stack-live-refresh-btn"
        :disabled="liveLoading"
        @click="refreshLiveStatus"
      >
        <span v-if="liveLoading" class="spinner" aria-hidden="true" />
        <BaseIcon v-else name="refresh" :size="13" />
        <span>Refresh Live Status</span>
      </button>
    </template>

    <div v-if="currentStack" class="insp-stack">
      <div v-if="currentStack.last_error" class="alert-banner" role="alert">
        <BaseIcon name="alert-circle" :size="16" />
        <span class="err-copy">{{ currentStack.last_error }}</span>
      </div>

      <div v-if="liveError" class="alert-banner" role="alert">
        <BaseIcon name="alert-circle" :size="16" />
        <span class="err-copy">{{ liveError }}</span>
      </div>

      <dl class="kv-grid">
        <div class="kv-row">
          <dt>Status</dt>
          <dd>
            <StatusDot
              :status="liveReport?.status ?? currentStack.status"
              :label="stackStatusLabel(liveReport?.status ?? currentStack.status)"
              :variant="stackStatusVariant(liveReport?.status ?? currentStack.status)"
            />
          </dd>
        </div>
        <div class="kv-row">
          <dt>Target Node</dt>
          <dd class="font-mono">{{ nodeLabel }}</dd>
        </div>
        <div class="kv-row">
          <dt>Spec SHA-256</dt>
          <dd class="font-mono" :title="currentStack.spec_sha256">
            {{ truncateDigest(currentStack.spec_sha256, 16) }}
          </dd>
        </div>
        <div class="kv-row">
          <dt>Last Reconciled</dt>
          <dd class="font-mono" :title="formatUtcTimestamp(currentStack.last_reconciled_at)">
            {{ formatRelativeTime(currentStack.last_reconciled_at) }}
          </dd>
        </div>
        <div v-if="hasBindMounts" class="kv-row">
          <dt>Security Profile</dt>
          <dd><span class="badge badge-amber">Host Bind Mounts</span></dd>
        </div>
      </dl>

      <div class="segmented-control" role="group" aria-label="Stack inspection view">
        <button
          type="button"
          class="segmented-btn"
          :class="{ 'is-active': activeSection === 'services' }"
          @click="activeSection = 'services'"
        >
          Services ({{ serviceEntries.length }})
        </button>
        <button
          type="button"
          class="segmented-btn"
          :class="{ 'is-active': activeSection === 'yaml' }"
          @click="activeSection = 'yaml'"
        >
          Compose YAML
        </button>
        <button
          type="button"
          class="segmented-btn"
          :class="{ 'is-active': activeSection === 'spec' }"
          @click="activeSection = 'spec'"
        >
          Normalized Spec
        </button>
      </div>

      <div v-if="activeSection === 'services'" class="svc-list">
        <p v-if="serviceEntries.length === 0" class="muted-note">No services defined.</p>
        <div v-for="[svcName, svcSpec] in serviceEntries" :key="svcName" class="svc-row">
          <div class="svc-head">
            <div class="svc-title">
              <span class="font-semibold">{{ svcName }}</span>
              <span class="font-mono sub-copy">{{ svcSpec.image }}</span>
            </div>
            <div class="svc-status-meta">
              <StatusDot
                v-if="liveByService.get(svcName)"
                :status="liveByService.get(svcName)!.status"
                :label="`${capitalizeLabel(liveByService.get(svcName)!.status)} (${liveByService.get(svcName)!.running_replicas}/${liveByService.get(svcName)!.desired_replicas})`"
              />
              <span v-else class="badge badge-neutral font-mono">
                {{ svcSpec.replicas }} replica{{ svcSpec.replicas === 1 ? '' : 's' }}
              </span>
            </div>
          </div>

          <div v-if="svcSpec.ports.length > 0" class="svc-meta-line">
            <span class="meta-key">Ports:</span>
            <span class="font-mono">
              {{
                svcSpec.ports
                  .map((p) => `${p.host_ip ? `${p.host_ip}:` : ''}${p.host_port ?? 'auto'}:${p.container_port}/${p.protocol}`)
                  .join(', ')
              }}
            </span>
          </div>

          <div v-if="svcSpec.volumes.length > 0" class="svc-meta-line">
            <span class="meta-key">Mounts:</span>
            <span class="mount-chips">
              <span
                v-for="(m, idx) in svcSpec.volumes"
                :key="idx"
                class="badge font-mono"
                :class="m.kind === 'bind' ? 'badge-amber' : 'badge-neutral'"
              >
                {{ m.kind }}: {{ m.source }} → {{ m.target }}{{ m.read_only ? ' (ro)' : '' }}
              </span>
            </span>
          </div>

          <div v-if="liveByService.get(svcName)?.container_ids.length" class="svc-meta-line">
            <span class="meta-key">Containers:</span>
            <span class="font-mono">
              {{ liveByService.get(svcName)!.container_ids.map((id) => truncateDigest(id, 12)).join(', ') }}
            </span>
          </div>
        </div>
      </div>

      <pre v-else-if="activeSection === 'yaml'" class="code-pre font-mono">{{ currentStack.compose_yaml }}</pre>

      <pre v-else class="code-pre font-mono">{{ JSON.stringify(currentStack.normalized_spec, null, 2) }}</pre>
    </div>
  </SlideOverDrawer>
</template>

<style scoped>
.insp-stack { display: flex; flex-direction: column; gap: 16px; }
.err-copy { flex: 1; word-break: break-word; }
.kv-grid { margin: 0; display: flex; flex-direction: column; gap: 8px; }
.kv-row {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  padding-bottom: 8px;
  border-bottom: 1px solid var(--color-border-subtle);
  font-size: var(--text-caption);
}
.kv-row dt { color: var(--text-muted); }
.kv-row dd { margin: 0; text-align: right; word-break: break-all; }
.svc-list { display: flex; flex-direction: column; gap: 12px; }
.svc-row {
  padding: 12px;
  border-radius: var(--rounded-md);
  background-color: var(--bg-surface);
  border: 1px solid var(--color-border-subtle);
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.svc-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.svc-title { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.sub-copy { font-size: 11px; color: var(--text-muted); word-break: break-all; }
.svc-meta-line { display: flex; flex-wrap: wrap; align-items: baseline; gap: 8px; font-size: var(--text-caption); }
.meta-key { color: var(--text-muted); font-size: 11px; }
.mount-chips { display: inline-flex; flex-wrap: wrap; gap: 4px; }
.muted-note { font-size: var(--text-caption); color: var(--text-muted); }
.code-pre {
  margin: 0;
  padding: 12px;
  border-radius: var(--rounded-md);
  background-color: var(--bg-terminal);
  border: 1px solid var(--color-border-subtle);
  font-size: 12px;
  line-height: 1.5;
  max-height: 460px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-word;
}
</style>
