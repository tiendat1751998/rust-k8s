<script setup lang="ts">
import type { ClusterSummaryDto } from '@/api/hosts';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import { formatRelativeTime, runtimeBadgeClass } from '@/utils/format';

const RUNTIME_KIND = {
  KUBERNETES: 'kubernetes',
} as const;

const CLUSTER_MODE = {
  DIRECT: 'direct',
  AGENT_TUNNEL: 'agent_tunnel',
} as const;

const CLUSTER_KIND_LABELS: Record<string, string> = {
  kubernetes: 'Kubernetes',
  docker_swarm: 'Swarm',
};

const AUTH_MODE_LABELS: Record<string, string> = {
  host_local_kubeconfig: 'Zero-SSH Master Relay',
  kubeconfig: 'Kubeconfig',
  in_cluster_sa: 'In-Cluster SA',
  eks_sts: 'AWS EKS STS',
  eks_iam: 'AWS EKS IAM',
};

const MENU_UI = {
  content:
    'z-[60] min-w-[165px] bg-[var(--bg-elevated)] border border-[var(--color-border-strong)] shadow-[var(--shadow-elevated)]',
};

const clusterColumns: TableColumn[] = [
  { key: 'name', label: 'Cluster Name', sortable: true },
  { key: 'kind', label: 'Kind', sortable: true },
  { key: 'connection_mode', label: 'Transport', sortable: true },
  { key: 'api_endpoint', label: 'API Endpoint', mono: true, sortable: true },
  { key: 'status', label: 'Status', sortable: true },
  { key: 'checked_at', label: 'Checked At', mono: true, sortable: true },
  { key: 'actions', label: 'Actions', align: 'right' },
];

const props = defineProps<{
  rows: ClusterSummaryDto[];
  hostNamesById: Map<string, string>;
  loading: boolean;
  error: string | null;
  testingClusterId: string | null;
  isAdmin: boolean;
  isOperatorOrHigher: boolean;
}>();

const emit = defineEmits<{
  retry: [];
  create: [];
  test: [cluster: ClusterSummaryDto];
  edit: [cluster: ClusterSummaryDto];
  delete: [cluster: ClusterSummaryDto];
}>();

const asCluster = (row: Record<string, unknown>): ClusterSummaryDto =>
  row as unknown as ClusterSummaryDto;

function clusterKindLabel(kind: string): string {
  return CLUSTER_KIND_LABELS[kind] ?? kind;
}

function clusterConnectionModeLabel(mode?: string): string {
  return mode === CLUSTER_MODE.AGENT_TUNNEL ? 'Tunnel Relay' : 'Direct API';
}

function clusterAuthModeLabel(mode?: string): string {
  return AUTH_MODE_LABELS[mode ?? ''] ?? 'Kubeconfig';
}

function relayLabelForCluster(c: ClusterSummaryDto): string | null {
  if ((c.connection_mode ?? CLUSTER_MODE.DIRECT) !== CLUSTER_MODE.AGENT_TUNNEL) return null;
  if (!c.relay_node_id) return 'Unassigned Relay';
  return props.hostNamesById.get(c.relay_node_id) ?? `node:${c.relay_node_id.slice(0, 8)}`;
}

function clusterMenuItems(cluster: ClusterSummaryDto) {
  const items: { label: string; icon: string; color?: 'error'; onSelect: () => void }[] = [];
  if (props.isAdmin) {
    items.push(
      { label: 'Edit Cluster', icon: 'lucide:pencil', onSelect: () => emit('edit', cluster) },
      { label: 'Delete Cluster', icon: 'lucide:trash-2', color: 'error', onSelect: () => emit('delete', cluster) },
    );
  }
  return [items];
}
</script>

<template>
  <OperationalTable
    :columns="clusterColumns"
    :rows="(rows as unknown as Record<string, unknown>[])"
    :loading="loading"
    :error="error"
    empty-title="No clusters registered"
    empty-description="Register a Kubernetes or Docker Swarm cluster."
    @retry="emit('retry')"
  >
    <template #empty-actions>
      <button v-if="isAdmin" type="button" class="btn btn-secondary btn-sm" @click="emit('create')">Register Cluster</button>
    </template>
    <template #cell-name="{ row }">
      <div class="host-cell">
        <div class="host-id-row">
          <span class="font-semibold">{{ asCluster(row).name }}</span>
          <CopyButton :value="asCluster(row).id" size="xs" aria-label="Copy cluster ID" />
        </div>
        <span v-if="asCluster(row).kind === RUNTIME_KIND.KUBERNETES" class="sub-caption font-mono">
          {{ clusterAuthModeLabel(asCluster(row).auth_mode) }}
        </span>
      </div>
    </template>
    <template #cell-kind="{ row }">
      <span class="badge font-mono" :class="runtimeBadgeClass(asCluster(row).kind)">{{ clusterKindLabel(asCluster(row).kind) }}</span>
    </template>
    <template #cell-connection_mode="{ row }">
      <div class="tunnel-cell">
        <span
          class="badge font-mono"
          :class="(asCluster(row).connection_mode ?? CLUSTER_MODE.DIRECT) === CLUSTER_MODE.AGENT_TUNNEL ? 'badge-agent' : 'transport-direct'"
        >
          {{ clusterConnectionModeLabel(asCluster(row).connection_mode) }}
        </span>
        <span v-if="relayLabelForCluster(asCluster(row))" class="sub-caption font-mono">
          {{ relayLabelForCluster(asCluster(row)) }}
        </span>
      </div>
    </template>
    <template #cell-api_endpoint="{ row }">
      <div class="host-id-row">
        <span class="truncate">{{ asCluster(row).api_endpoint ?? '--' }}</span>
        <CopyButton v-if="asCluster(row).api_endpoint" :value="asCluster(row).api_endpoint!" size="xs" aria-label="Copy API endpoint" />
      </div>
    </template>
    <template #cell-status="{ row }"><StatusDot :status="asCluster(row).status" /></template>
    <template #cell-checked_at="{ row }">{{ formatRelativeTime(asCluster(row).checked_at) }}</template>
    <template #cell-actions="{ row }">
      <div class="row-actions">
        <button v-if="isOperatorOrHigher" type="button" class="btn btn-secondary btn-xs" :disabled="testingClusterId === asCluster(row).id" @click="emit('test', asCluster(row))">Test Connection</button>
        <UDropdownMenu
          v-if="isAdmin"
          :items="clusterMenuItems(asCluster(row))"
          :content="{ align: 'end', sideOffset: 6 }"
          :ui="MENU_UI"
        >
          <button
            type="button"
            class="btn btn-secondary btn-xs icon-btn"
            :aria-label="`Cluster actions for ${asCluster(row).name}`"
            :data-testid="`cluster-actions-menu-${asCluster(row).id}`"
          >
            <BaseIcon name="lucide:more-vertical" :size="14" />
          </button>
        </UDropdownMenu>
      </div>
    </template>
    <template #mobile-card="{ row }">
      <div class="m-head">
        <div class="m-title-block">
          <span class="font-semibold truncate">{{ asCluster(row).name }}</span>
          <span class="sub-caption font-mono truncate">{{ asCluster(row).api_endpoint ?? '--' }}</span>
        </div>
        <StatusDot :status="asCluster(row).status" />
      </div>
      <div class="m-meta font-mono">
        <span class="badge badge-neutral">{{ clusterKindLabel(asCluster(row).kind) }}</span>
        <span class="badge badge-neutral">{{ clusterConnectionModeLabel(asCluster(row).connection_mode) }}</span>
        <span v-if="relayLabelForCluster(asCluster(row))" class="badge badge-neutral">{{ relayLabelForCluster(asCluster(row)) }}</span>
      </div>
      <div class="row-actions mobile-card-actions">
        <button v-if="isOperatorOrHigher" type="button" class="btn btn-secondary btn-xs" :disabled="testingClusterId === asCluster(row).id" @click="emit('test', asCluster(row))">Test</button>
        <button v-if="isAdmin" type="button" class="btn btn-secondary btn-xs" @click="emit('edit', asCluster(row))">Edit</button>
        <button v-if="isAdmin" type="button" class="btn btn-danger btn-xs" @click="emit('delete', asCluster(row))">Delete</button>
      </div>
    </template>
  </OperationalTable>
</template>

<style scoped>
.host-cell, .tunnel-cell { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.host-id-row { display: inline-flex; align-items: center; gap: 8px; min-width: 0; }
.transport-direct { background-color: var(--surface-1); border-color: var(--color-border-strong); color: var(--text-secondary); }
.sub-caption { font-size: 11px; color: var(--text-muted); }
.row-actions { display: inline-flex; align-items: center; gap: 8px; justify-content: flex-end; flex-wrap: nowrap; }
.mobile-card-actions { flex-wrap: wrap; justify-content: flex-start; padding-top: 4px; }
.m-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 8px; }
.m-title-block { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.m-meta { display: flex; flex-wrap: wrap; gap: 8px 12px; font-size: var(--text-caption); color: var(--text-secondary); }
</style>
