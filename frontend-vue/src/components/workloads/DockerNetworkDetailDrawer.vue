<script setup lang="ts">
import { onUnmounted, ref, watch } from 'vue';
import { inspectDockerNetworkDetail, type DockerNetworkDetailDto } from '@/api/dockerOps';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import { isAbortError } from '@/utils/format';

const props = defineProps<{
  open: boolean;
  networkIdOrName: string;
  networkName?: string;
  nodeId: string;
  nodeLabel?: string;
}>();

const emit = defineEmits<{ close: [] }>();

const auth = useAuthStore();
const loading = ref(false);
const errorMessage = ref<string | null>(null);
const detail = ref<DockerNetworkDetailDto | null>(null);

let controller: AbortController | null = null;

async function loadDetail(): Promise<void> {
  if (!props.open || !props.networkIdOrName) return;
  controller?.abort();
  const ctrl = new AbortController();
  controller = ctrl;
  loading.value = true;
  errorMessage.value = null;
  try {
    const res = await inspectDockerNetworkDetail(
      props.networkIdOrName,
      props.nodeId || undefined,
      ctrl.signal,
    );
    if (controller !== ctrl || ctrl.signal.aborted) return;
    detail.value = res.data;
  } catch (err) {
    if (isAbortError(err) || controller !== ctrl) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to inspect Docker network detail.';
  } finally {
    if (controller === ctrl) {
      controller = null;
      loading.value = false;
    }
  }
}

watch(
  [() => props.open, () => props.networkIdOrName, () => props.nodeId],
  ([isOpen]) => {
    if (isOpen && props.networkIdOrName) {
      detail.value = null;
      void loadDetail();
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
    :title="`Network Detail · ${networkName || networkIdOrName}`"
    :subtitle="nodeLabel || nodeId || 'Docker Host'"
    width="min(600px, 100vw)"
    @close="emit('close')"
  >
    <div class="net-body" data-testid="docker-network-detail-drawer">
      <div class="drawer-toolbar">
        <span class="sub-copy font-mono">IPAM pools, flags &amp; connected container endpoints</span>
        <button
          type="button"
          class="btn btn-secondary btn-xs"
          data-testid="network-detail-refresh-btn"
          :disabled="loading"
          @click="loadDetail"
        >
          <span v-if="loading" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="refresh" :size="13" />
          <span>Refresh</span>
        </button>
      </div>

      <div v-if="errorMessage" class="alert-banner" role="alert" data-testid="network-detail-error">
        <BaseIcon name="alert-circle" :size="15" />
        <span class="flex-1">{{ errorMessage }}</span>
        <button type="button" class="btn btn-secondary btn-xs" @click="loadDetail">Retry</button>
      </div>

      <div v-if="loading && !detail" class="skeleton-stack" aria-busy="true">
        <USkeleton class="h-16 w-full" />
        <USkeleton class="h-28 w-full" />
      </div>

      <template v-else-if="detail">
        <div class="flag-badges font-mono">
          <span class="badge badge-sky">driver: {{ detail.driver }}</span>
          <span class="badge badge-neutral">scope: {{ detail.scope }}</span>
          <span v-if="detail.internal" class="badge badge-amber">internal</span>
          <span v-if="detail.attachable" class="badge badge-teal">attachable</span>
          <span v-if="detail.enable_ipv6" class="badge badge-neutral">IPv6</span>
          <span v-if="detail.endpoints_truncated" class="badge badge-amber">endpoints truncated</span>
        </div>

        <section class="detail-section">
          <h3 class="section-title">IPAM Pools ({{ detail.ipam_pools.length }})</h3>
          <p v-if="detail.ipam_pools.length === 0" class="sub-copy">No IPAM subnet pools reported.</p>
          <div v-else class="pool-list font-mono" data-testid="network-detail-ipam-list">
            <div v-for="(pool, idx) in detail.ipam_pools" :key="idx" class="pool-card">
              <span>Subnet: <strong>{{ pool.subnet || '--' }}</strong></span>
              <span>Gateway: <strong>{{ pool.gateway || '--' }}</strong></span>
              <span v-if="pool.ip_range">Range: <strong>{{ pool.ip_range }}</strong></span>
            </div>
          </div>
        </section>

        <section class="detail-section">
          <h3 class="section-title">Connected Endpoints ({{ detail.endpoints.length }})</h3>
          <p v-if="detail.endpoints.length === 0" class="sub-copy">No containers attached to this network.</p>
          <div v-else class="table-scroll-wrapper">
            <table class="operational-table" data-testid="network-detail-endpoints-table">
              <thead>
                <tr>
                  <th scope="col">Container</th>
                  <th scope="col">IPv4</th>
                  <th scope="col">MAC</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="ep in detail.endpoints" :key="ep.container_id">
                  <td class="font-mono">{{ ep.container_name }}</td>
                  <td class="font-mono">{{ ep.ipv4_address || '--' }}</td>
                  <td class="font-mono">{{ ep.mac_address || '--' }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>

        <section v-if="Object.keys(detail.options ?? {}).length > 0" class="detail-section">
          <h3 class="section-title">Driver Options</h3>
          <dl class="labels-list font-mono">
            <div v-for="(val, key) in detail.options" :key="key" class="label-row">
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
.net-body { display: flex; flex-direction: column; gap: 14px; }
.drawer-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.sub-copy { font-size: 12px; color: var(--text-muted); margin: 0; }
.skeleton-stack { display: flex; flex-direction: column; gap: 10px; }
.flag-badges { display: flex; flex-wrap: wrap; gap: 6px; }
.detail-section { display: flex; flex-direction: column; gap: 8px; }
.section-title { margin: 0; font-size: var(--text-caption); font-weight: 600; color: var(--text-secondary); }
.pool-list { display: flex; flex-direction: column; gap: 6px; font-size: 12px; }
.pool-card { display: flex; flex-wrap: wrap; gap: 12px; padding: 8px 10px; border-radius: var(--rounded-sm); background: var(--surface-1); border: 1px solid var(--color-border-subtle); color: var(--text-secondary); }
.labels-list { margin: 0; display: flex; flex-direction: column; gap: 6px; font-size: 11px; }
.label-row { display: flex; justify-content: space-between; gap: 8px; padding: 6px 8px; border-radius: var(--rounded-sm); background: var(--surface-1); border: 1px solid var(--color-border-subtle); }
.label-row dt { color: var(--text-muted); word-break: break-all; }
.label-row dd { margin: 0; color: var(--text-primary); word-break: break-all; text-align: right; }
</style>
