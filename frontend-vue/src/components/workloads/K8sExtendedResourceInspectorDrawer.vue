<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import { ApiError } from '@/api/client';
import { CAPABILITY } from '@/api/iam';
import {
  K8S_EXPLORER_DETAIL_KIND,
  getK8sExplorerDetail,
  toK8sMultiPodLogKind,
  type K8sExplorerDetailResponse,
  type K8sMultiPodLogKind,
} from '@/api/k8sOps';
import type { K8sExplorerItemDto } from '@/api/workloads';
import BaseIcon from '@/components/common/BaseIcon.vue';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import { useAuthStore } from '@/stores/authStore';
import { formatUtcTimestamp, isAbortError, workloadKindLabel } from '@/utils/format';

const PVC_PHASE = { BOUND: 'bound', PENDING: 'pending', LOST: 'lost' } as const;

const props = withDefaults(
  defineProps<{
    open: boolean;
    clusterId?: string;
    target: K8sExplorerItemDto | null;
  }>(),
  {
    clusterId: '',
  },
);

const emit = defineEmits<{
  close: [];
  'open-multipod-logs': [payload: { kind: K8sMultiPodLogKind; namespace: string; name: string; clusterId?: string }];
}>();

const auth = useAuthStore();

const loading = ref(false);
const errorMessage = ref<string | null>(null);
const detail = ref<K8sExplorerDetailResponse | null>(null);

let activeController: AbortController | null = null;
let fetchEpoch = 0;

const canReadK8s = computed(() => auth.can(CAPABILITY.K8S_READ));

const multiPodKind = computed(() => (props.target ? toK8sMultiPodLogKind(props.target.kind) : null));
const labelEntries = computed(() => Object.entries(detail.value?.labels ?? {}));

function pvcPhaseBadgeClass(phase: string): string {
  const norm = phase.trim().toLowerCase();
  if (norm === PVC_PHASE.BOUND) return 'badge-emerald';
  if (norm === PVC_PHASE.PENDING) return 'badge-amber';
  if (norm === PVC_PHASE.LOST) return 'badge-rose';
  return 'badge-neutral';
}

async function fetchDetail(): Promise<void> {
  if (!props.open || !props.target || !canReadK8s.value) return;

  fetchEpoch += 1;
  const myEpoch = fetchEpoch;
  activeController?.abort();
  const ctrl = new AbortController();
  activeController = ctrl;

  loading.value = true;
  errorMessage.value = null;

  try {
    const cid = props.target.cluster_id || (props.clusterId && props.clusterId !== 'all' ? props.clusterId : undefined);
    const res = await getK8sExplorerDetail(
      props.target.kind,
      props.target.namespace,
      props.target.name,
      cid,
      ctrl.signal,
    );
    if (myEpoch !== fetchEpoch || ctrl.signal.aborted) return;
    detail.value = res.data;
  } catch (err) {
    if (isAbortError(err) || myEpoch !== fetchEpoch) return;
    errorMessage.value =
      err instanceof ApiError || err instanceof Error
        ? err.message
        : 'Failed to inspect Kubernetes resource details.';
  } finally {
    if (myEpoch === fetchEpoch) {
      loading.value = false;
      activeController = null;
    }
  }
}

function handleOpenLogs(): void {
  if (!props.target || !multiPodKind.value) return;
  emit('open-multipod-logs', {
    kind: multiPodKind.value,
    namespace: props.target.namespace || 'default',
    name: props.target.name,
    clusterId: detail.value?.cluster_id || props.target.cluster_id || props.clusterId || undefined,
  });
}

watch(
  () => [props.open, props.target?.kind ?? '', props.target?.namespace ?? '', props.target?.name ?? ''] as const,
  ([isOpen]) => {
    fetchEpoch += 1;
    activeController?.abort();
    activeController = null;
    detail.value = null;
    errorMessage.value = null;
    if (isOpen && props.target) {
      void fetchDetail();
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  fetchEpoch += 1;
  activeController?.abort();
  activeController = null;
});
</script>

<template>
  <SlideOverDrawer
    :open="open"
    :title="target ? `${workloadKindLabel(target.kind)}: ${target.name}` : 'Resource Inspector'"
    :subtitle="target ? `Namespace: ${target.namespace || 'cluster-scoped'}` : undefined"
    width="min(760px, 100vw)"
    @close="emit('close')"
  >
    <template #header-extra>
      <button
        v-if="multiPodKind && canReadK8s"
        type="button"
        class="btn btn-primary btn-xs"
        data-testid="ext-inspector-multipod-logs-btn"
        @click="handleOpenLogs"
      >
        <BaseIcon name="terminal" :size="12" />
        <span>Multi-Pod Logs</span>
      </button>
      <button
        type="button"
        class="btn btn-secondary btn-xs"
        :disabled="loading || !canReadK8s"
        @click="fetchDetail"
      >
        <span v-if="loading" class="spinner" aria-hidden="true" />
        <BaseIcon v-else name="refresh" :size="12" />
        <span>Refresh</span>
      </button>
    </template>

    <div class="ext-body" data-testid="k8s-extended-inspector-drawer">
      <div v-if="!canReadK8s" class="tone-banner-info" role="status">
        <BaseIcon name="lock" :size="15" />
        <span>Inspecting Kubernetes resource details requires <span class="font-mono">k8s:read</span> permission.</span>
      </div>

      <div v-else-if="errorMessage" class="alert-banner" role="alert">
        <BaseIcon name="alert-circle" :size="15" />
        <span>{{ errorMessage }}</span>
      </div>

      <div v-else-if="loading && !detail" class="ext-empty">Loading resource details...</div>

      <template v-else-if="detail">
        <div class="meta-strip card">
          <div class="kv-cell"><span class="kv-k">Status</span><strong class="font-mono">{{ detail.item.status }}</strong></div>
          <div class="kv-cell"><span class="kv-k">Resource Version</span><strong class="font-mono">{{ detail.resource_version || '--' }}</strong></div>
          <div class="kv-cell"><span class="kv-k">Annotations</span><strong class="font-mono">{{ detail.annotations_count }}</strong></div>
          <div class="kv-cell"><span class="kv-k">UID</span><strong class="font-mono text-xs break-all">{{ detail.uid || '--' }}</strong></div>
        </div>

        <!-- Job Structured Detail -->
        <template v-if="detail.details?.detail_kind === K8S_EXPLORER_DETAIL_KIND.JOB">
          <div class="card detail-card">
            <h3 class="sec-cap">JOB EXECUTION</h3>
            <dl class="kv-grid">
              <div><dt>Succeeded / Completions</dt><dd class="font-mono">{{ detail.details.succeeded }} / {{ detail.details.completions ?? '--' }}</dd></div>
              <div><dt>Active / Failed</dt><dd class="font-mono">{{ detail.details.active }} / {{ detail.details.failed }}</dd></div>
              <div><dt>Parallelism / Backoff</dt><dd class="font-mono">{{ detail.details.parallelism ?? '--' }} / {{ detail.details.backoff_limit ?? '--' }}</dd></div>
              <div><dt>Completion Mode</dt><dd class="font-mono">{{ detail.details.completion_mode || 'NonIndexed' }}</dd></div>
              <div><dt>Suspended</dt><dd class="font-mono">{{ detail.details.suspend ? 'Yes' : 'No' }}</dd></div>
              <div><dt>Started</dt><dd class="font-mono">{{ formatUtcTimestamp(detail.details.start_time) }}</dd></div>
              <div><dt>Completed</dt><dd class="font-mono">{{ formatUtcTimestamp(detail.details.completion_time) }}</dd></div>
            </dl>
          </div>
          <div v-if="detail.details.containers.length > 0" class="card detail-card">
            <h3 class="sec-cap">CONTAINERS ({{ detail.details.containers.length }})</h3>
            <ul class="plain-list font-mono">
              <li v-for="c in detail.details.containers" :key="c.name"><strong>{{ c.name }}</strong> · {{ c.image }}</li>
            </ul>
          </div>
          <div v-if="detail.details.conditions.length > 0" class="card detail-card">
            <h3 class="sec-cap">CONDITIONS</h3>
            <ul class="plain-list font-mono">
              <li v-for="cond in detail.details.conditions" :key="cond.condition_type">
                <span class="badge badge-sky">{{ cond.condition_type }}={{ cond.status }}</span>
                <span v-if="cond.reason" class="ml-2">{{ cond.reason }}</span>
              </li>
            </ul>
          </div>
        </template>

        <!-- StatefulSet Structured Detail -->
        <template v-else-if="detail.details?.detail_kind === K8S_EXPLORER_DETAIL_KIND.STATEFUL_SET">
          <div class="card detail-card">
            <h3 class="sec-cap">STATEFULSET SPEC &amp; REPLICAS</h3>
            <dl class="kv-grid">
              <div><dt>Headless Service</dt><dd class="font-mono">{{ detail.details.service_name || '--' }}</dd></div>
              <div><dt>Pod Management</dt><dd class="font-mono">{{ detail.details.pod_management_policy || '--' }}</dd></div>
              <div><dt>Update Strategy</dt><dd class="font-mono">{{ detail.details.update_strategy || '--' }}</dd></div>
              <div><dt>Ready / Desired</dt><dd class="font-mono">{{ detail.details.ready_replicas }} / {{ detail.details.replicas }}</dd></div>
              <div><dt>Current / Updated</dt><dd class="font-mono">{{ detail.details.current_replicas }} / {{ detail.details.updated_replicas }}</dd></div>
              <div><dt>Revisions</dt><dd class="font-mono">{{ detail.details.current_revision || '--' }} → {{ detail.details.update_revision || '--' }}</dd></div>
            </dl>
          </div>
          <div v-if="detail.details.volume_claim_templates.length > 0" class="card detail-card">
            <h3 class="sec-cap">VOLUME CLAIM TEMPLATES</h3>
            <div class="table-scroll-wrapper">
              <table class="operational-table">
                <thead><tr><th>Name</th><th>StorageClass</th><th>Access Modes</th><th>Request</th></tr></thead>
                <tbody>
                  <tr v-for="vct in detail.details.volume_claim_templates" :key="vct.name">
                    <td class="font-mono font-semibold">{{ vct.name }}</td>
                    <td class="font-mono">{{ vct.storage_class_name || '--' }}</td>
                    <td class="font-mono">{{ vct.access_modes.join(', ') || '--' }}</td>
                    <td class="font-mono">{{ vct.storage_request || '--' }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
          <div v-if="detail.details.containers.length > 0" class="card detail-card">
            <h3 class="sec-cap">CONTAINERS</h3>
            <ul class="plain-list font-mono">
              <li v-for="c in detail.details.containers" :key="c.name"><strong>{{ c.name }}</strong> · {{ c.image }}</li>
            </ul>
          </div>
        </template>

        <!-- DaemonSet Structured Detail -->
        <template v-else-if="detail.details?.detail_kind === K8S_EXPLORER_DETAIL_KIND.DAEMON_SET">
          <div class="card detail-card">
            <h3 class="sec-cap">DAEMONSET SCHEDULING</h3>
            <dl class="kv-grid">
              <div><dt>Update Strategy</dt><dd class="font-mono">{{ detail.details.update_strategy || '--' }}</dd></div>
              <div><dt>Ready / Desired</dt><dd class="font-mono">{{ detail.details.number_ready }} / {{ detail.details.desired_number_scheduled }}</dd></div>
              <div><dt>Available / Updated</dt><dd class="font-mono">{{ detail.details.number_available }} / {{ detail.details.updated_number_scheduled }}</dd></div>
              <div><dt>Misscheduled</dt><dd class="font-mono">{{ detail.details.number_misscheduled }}</dd></div>
              <div><dt>Tolerations</dt><dd class="font-mono">{{ detail.details.tolerations_count }}</dd></div>
            </dl>
            <div v-if="Object.keys(detail.details.node_selector).length > 0" class="chip-wrap">
              <span v-for="(v, k) in detail.details.node_selector" :key="k" class="badge badge-neutral font-mono">{{ k }}={{ v }}</span>
            </div>
          </div>
          <div v-if="detail.details.containers.length > 0" class="card detail-card">
            <h3 class="sec-cap">CONTAINERS</h3>
            <ul class="plain-list font-mono">
              <li v-for="c in detail.details.containers" :key="c.name"><strong>{{ c.name }}</strong> · {{ c.image }}</li>
            </ul>
          </div>
        </template>

        <!-- Ingress Structured Detail -->
        <template v-else-if="detail.details?.detail_kind === K8S_EXPLORER_DETAIL_KIND.INGRESS">
          <div class="card detail-card">
            <h3 class="sec-cap">INGRESS CONTROLLER &amp; ENDPOINTS</h3>
            <dl class="kv-grid">
              <div><dt>IngressClass</dt><dd class="font-mono">{{ detail.details.ingress_class_name || '--' }}</dd></div>
              <div>
                <dt>LoadBalancer Addresses</dt>
                <dd class="font-mono">
                  {{ detail.details.load_balancer_addresses.map((a) => a.hostname || a.ip).filter(Boolean).join(', ') || '--' }}
                </dd>
              </div>
              <div v-if="detail.details.default_backend">
                <dt>Default Backend</dt>
                <dd class="font-mono">{{ detail.details.default_backend.service_name }}:{{ detail.details.default_backend.service_port || '--' }}</dd>
              </div>
            </dl>
          </div>
          <div v-if="detail.details.rules.length > 0" class="card detail-card">
            <h3 class="sec-cap">ROUTING RULES</h3>
            <div class="table-scroll-wrapper">
              <table class="operational-table">
                <thead><tr><th>Host</th><th>Path</th><th>Type</th><th>Backend</th></tr></thead>
                <tbody>
                  <template v-for="(rule, rIdx) in detail.details.rules" :key="rIdx">
                    <tr v-for="(p, pIdx) in rule.paths" :key="`${rIdx}-${pIdx}`">
                      <td class="font-mono font-semibold">{{ rule.host || '*' }}</td>
                      <td class="font-mono">{{ p.path }}</td>
                      <td class="font-mono">{{ p.path_type }}</td>
                      <td class="font-mono">{{ p.backend ? `${p.backend.service_name}:${p.backend.service_port || '--'}` : '--' }}</td>
                    </tr>
                  </template>
                </tbody>
              </table>
            </div>
          </div>
          <div v-if="detail.details.tls.length > 0" class="card detail-card">
            <h3 class="sec-cap">TLS CERTIFICATES</h3>
            <ul class="plain-list font-mono">
              <li v-for="(tls, idx) in detail.details.tls" :key="idx">
                <strong>{{ tls.secret_name || 'default' }}</strong> → {{ tls.hosts.join(', ') || '*' }}
              </li>
            </ul>
          </div>
        </template>

        <!-- PVC Structured Detail -->
        <template v-else-if="detail.details?.detail_kind === K8S_EXPLORER_DETAIL_KIND.PVC">
          <div class="card detail-card">
            <h3 class="sec-cap">PERSISTENT VOLUME CLAIM</h3>
            <dl class="kv-grid">
              <div><dt>Phase</dt><dd><span class="badge font-mono" :class="pvcPhaseBadgeClass(detail.details.phase)">{{ detail.details.phase }}</span></dd></div>
              <div><dt>StorageClass</dt><dd class="font-mono">{{ detail.details.storage_class_name || '--' }}</dd></div>
              <div><dt>Bound Volume</dt><dd class="font-mono">{{ detail.details.volume_name || '--' }}</dd></div>
              <div><dt>Volume Mode</dt><dd class="font-mono">{{ detail.details.volume_mode || 'Filesystem' }}</dd></div>
              <div><dt>Requested / Capacity</dt><dd class="font-mono">{{ detail.details.requested_storage || '--' }} / {{ detail.details.capacity_storage || '--' }}</dd></div>
              <div><dt>Access Modes</dt><dd class="font-mono">{{ detail.details.access_modes.join(', ') || '--' }}</dd></div>
            </dl>
          </div>
        </template>

        <div v-if="labelEntries.length > 0" class="card detail-card">
          <h3 class="sec-cap">LABELS ({{ labelEntries.length }})</h3>
          <div class="chip-wrap">
            <span v-for="[k, v] in labelEntries" :key="k" class="badge badge-neutral font-mono">{{ k }}={{ v }}</span>
          </div>
        </div>
      </template>
    </div>
  </SlideOverDrawer>
</template>

<style scoped>
.ext-body { display: flex; flex-direction: column; gap: 12px; }
.meta-strip { padding: 12px; display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 10px; }
.kv-cell { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.kv-k { font-size: 10.5px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; color: var(--text-muted); }
.detail-card { padding: 12px 14px; display: flex; flex-direction: column; gap: 10px; overflow-x: auto; }
.sec-cap { margin: 0; font-size: 11px; font-weight: 600; letter-spacing: 0.05em; color: var(--text-muted); }
.kv-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 8px 12px; margin: 0; }
.kv-grid dt { font-size: 11px; color: var(--text-muted); }
.kv-grid dd { margin: 2px 0 0; font-size: var(--text-caption); color: var(--text-primary); }
.plain-list { margin: 0; padding-left: 16px; display: flex; flex-direction: column; gap: 4px; font-size: 12px; color: var(--text-primary); }
.chip-wrap { display: flex; gap: 6px; flex-wrap: wrap; }
.ext-empty { padding: 24px; text-align: center; color: var(--text-muted); font-size: var(--text-body-sm); }
.tone-banner-info { display: flex; align-items: center; gap: 8px; padding: 10px 12px; border-radius: var(--rounded-md); background: var(--bg-pill-sky); border: 1px solid var(--border-pill-sky); color: var(--fg-pill-sky); font-size: var(--text-caption); }
@media (max-width: 767px) {
  .btn { min-height: 44px; min-width: 44px; }
}
</style>
