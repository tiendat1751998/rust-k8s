<script setup lang="ts">
import { computed, ref } from 'vue';
import {
  PG_HA_STATUS,
  isPgClusterLocked,
  isPgReplicationSnapshot,
  isPromotePgStandbyResult,
  type PgHaClusterDto,
  type PgHaClusterStatus,
} from '@/api/pgHa';
import type { HostSummaryDto } from '@/api/hosts';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import { formatBytes, formatRelativeTime, formatUtcTimestamp } from '@/utils/format';
import { PAGE_SELECT_UI } from '@/utils/selectUi';

const pageSelectUi = { ...PAGE_SELECT_UI };

const props = defineProps<{
  clusters: PgHaClusterDto[];
  hosts: HostSummaryDto[];
  loading: boolean;
  error: string | null;
  busyId: string | null;
  isAdmin: boolean;
  isOperatorOrHigher: boolean;
}>();

const emit = defineEmits<{
  retry: [];
  create: [];
  edit: [cluster: PgHaClusterDto];
  inspect: [cluster: PgHaClusterDto];
  promote: [cluster: PgHaClusterDto];
  delete: [cluster: PgHaClusterDto];
}>();

const search = ref('');
const statusFilter = ref<'all' | PgHaClusterStatus>('all');

const STATUS_ITEMS = [
  { value: 'all', label: 'All Statuses' },
  { value: PG_HA_STATUS.HEALTHY, label: 'Healthy' },
  { value: PG_HA_STATUS.DEGRADED, label: 'Degraded' },
  { value: PG_HA_STATUS.UNREACHABLE, label: 'Unreachable' },
  { value: PG_HA_STATUS.FAILOVER_IN_PROGRESS, label: 'Failover Active' },
  { value: PG_HA_STATUS.UNKNOWN, label: 'Unknown' },
];

const hostById = computed(() => {
  const map = new Map<string, HostSummaryDto>();
  for (const h of props.hosts) map.set(h.id, h);
  return map;
});

const filteredClusters = computed(() => {
  const q = search.value.trim().toLowerCase();
  return props.clusters.filter((c) => {
    if (statusFilter.value !== 'all' && c.status !== statusFilter.value) return false;
    if (!q) return true;
    const standbyNames = c.standby_node_ids
      .map((id) => hostById.value.get(id)?.hostname ?? id)
      .join(' ')
      .toLowerCase();
    return (
      c.name.toLowerCase().includes(q) ||
      c.primary_hostname.toLowerCase().includes(q) ||
      c.dsn_secret_ref.toLowerCase().includes(q) ||
      standbyNames.includes(q)
    );
  });
});

function hostnameFor(nodeId: string): string {
  return hostById.value.get(nodeId)?.hostname ?? nodeId.slice(0, 8);
}

function lagRatioPct(lagBytes: number, maxLagBytes: number): number {
  if (maxLagBytes <= 0) return lagBytes > 0 ? 100 : 0;
  return Math.min(100, Math.round((lagBytes / maxLagBytes) * 100));
}

function lagBarClass(lagBytes: number, maxLagBytes: number): string {
  if (maxLagBytes > 0 && lagBytes > maxLagBytes) return 'bg-[var(--color-status-offline)]';
  if (maxLagBytes > 0 && lagBytes >= maxLagBytes * 0.8) return 'bg-[var(--color-status-warning)]';
  return 'bg-[var(--color-status-online)]';
}

function rowMenuItems(cluster: PgHaClusterDto) {
  const locked = isPgClusterLocked(cluster);
  const busy = props.busyId === cluster.id;
  return [
    [
      {
        label: 'Edit Cluster',
        icon: 'lucide:pencil',
        disabled: busy || locked,
        onSelect: () => emit('edit', cluster),
      },
      {
        label: 'Delete Cluster',
        icon: 'lucide:trash-2',
        color: 'error' as const,
        disabled: busy || locked,
        onSelect: () => emit('delete', cluster),
      },
    ],
  ];
}
</script>

<template>
  <section class="pg-ha-stack" aria-label="PostgreSQL HA Clusters">
    <FilterToolbar v-model:search="search" search-placeholder="Search PG HA clusters, primary, standbys, or env ref...">
      <template #filters>
        <USelectMenu
          v-model="statusFilter"
          :items="STATUS_ITEMS"
          value-key="value"
          label-key="label"
          :search-input="false"
          size="sm"
          color="neutral"
          variant="outline"
          aria-label="PG HA status filter"
          :ui="pageSelectUi"
        />
      </template>
    </FilterToolbar>

    <div v-if="error" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" />
      <span class="err-copy">{{ error }}</span>
      <button
        type="button"
        class="btn btn-secondary btn-xs"
        data-testid="pg-ha-retry-btn"
        @click="emit('retry')"
      >
        Retry
      </button>
    </div>

    <div v-if="loading && clusters.length === 0" class="pg-ha-grid" aria-busy="true">
      <div v-for="idx in 2" :key="idx" class="card skeleton-card p-4 space-y-3">
        <USkeleton class="h-4 w-40" />
        <USkeleton class="h-3 w-full" />
        <USkeleton class="h-3 w-2/3" />
      </div>
    </div>

    <EmptyState
      v-else-if="filteredClusters.length === 0"
      icon="database"
      :title="clusters.length === 0 ? 'No PostgreSQL HA clusters configured' : 'No PG HA clusters match filters'"
      :description="
        clusters.length === 0
          ? 'Register primary and standby hosts to monitor WAL replication.'
          : 'Adjust search or status filter.'
      "
    >
      <template #actions>
        <button
          v-if="clusters.length === 0 && isAdmin"
          type="button"
          class="btn btn-secondary btn-sm"
          data-testid="pg-ha-empty-create-btn"
          @click="emit('create')"
        >
          Register PG HA Cluster
        </button>
        <button
          v-else-if="clusters.length > 0"
          type="button"
          class="btn btn-secondary btn-sm"
          @click="search = ''; statusFilter = 'all'"
        >
          Clear Filters
        </button>
      </template>
    </EmptyState>

    <div v-else class="pg-ha-grid">
      <article
        v-for="cluster in filteredClusters"
        :key="cluster.id"
        class="card pg-cluster-card"
        :data-testid="`pg-ha-card-${cluster.id}`"
      >
        <header class="pg-card-head">
          <div class="pg-title-block">
            <div class="pg-title-row">
              <h3 class="pg-name">{{ cluster.name }}</h3>
              <StatusDot
                :status="cluster.status"
                :variant="cluster.status === PG_HA_STATUS.FAILOVER_IN_PROGRESS ? 'warning' : 'auto'"
                :label="cluster.status === PG_HA_STATUS.FAILOVER_IN_PROGRESS ? 'Failover Active' : undefined"
              />
              <span v-if="isPgClusterLocked(cluster)" class="badge badge-amber font-mono">
                Failover Lock {{ cluster.locked_until ? `until ${formatUtcTimestamp(cluster.locked_until)}` : 'Active' }}
              </span>
            </div>
            <div class="pg-meta-ids font-mono">
              <span>id:{{ cluster.id.slice(0, 8) }}</span>
              <CopyButton :value="cluster.id" size="xs" aria-label="Copy cluster ID" />
              <span class="meta-sep">·</span>
              <span>{{ cluster.dsn_secret_ref }}</span>
              <CopyButton :value="cluster.dsn_secret_ref" size="xs" aria-label="Copy DSN secret reference" />
              <template v-if="cluster.pg_data_dir">
                <span class="meta-sep">·</span>
                <span class="truncate">{{ cluster.pg_data_dir }}</span>
                <CopyButton :value="cluster.pg_data_dir" size="xs" aria-label="Copy PGDATA path" />
              </template>
            </div>
          </div>

          <div class="pg-actions">
            <button
              v-if="isOperatorOrHigher"
              type="button"
              class="btn btn-secondary btn-xs"
              :data-testid="`pg-ha-inspect-${cluster.id}`"
              :disabled="busyId === cluster.id || isPgClusterLocked(cluster)"
              @click="emit('inspect', cluster)"
            >
              <span v-if="busyId === cluster.id" class="spinner" aria-hidden="true" />
              <span>Inspect</span>
            </button>

            <button
              v-if="isAdmin"
              type="button"
              class="btn btn-danger btn-xs"
              :data-testid="`pg-ha-promote-${cluster.id}`"
              :disabled="
                busyId === cluster.id ||
                cluster.standby_node_ids.length === 0 ||
                isPgClusterLocked(cluster)
              "
              :title="
                cluster.standby_node_ids.length === 0
                  ? 'Register at least one standby node before promoting'
                  : 'Execute 4-Eyes guarded standby promotion'
              "
              @click="emit('promote', cluster)"
            >
              Promote Standby
            </button>

            <UDropdownMenu
              v-if="isAdmin"
              :items="rowMenuItems(cluster)"
              :content="{ align: 'end', sideOffset: 6 }"
              :ui="{ content: 'z-[60] min-w-[160px] bg-[var(--bg-elevated)] border border-[var(--color-border-strong)] shadow-[var(--shadow-elevated)]' }"
            >
              <button
                type="button"
                class="btn btn-secondary icon-btn"
                :aria-label="`More actions for ${cluster.name}`"
                :data-testid="`pg-ha-more-${cluster.id}`"
              >
                <BaseIcon name="lucide:more-vertical" :size="14" />
              </button>
            </UDropdownMenu>
          </div>
        </header>

        <div class="topology-grid">
          <div class="topo-node topo-primary">
            <span class="topo-role font-mono">PRIMARY</span>
            <div class="topo-host-row">
              <strong class="font-mono">{{ cluster.primary_hostname }}</strong>
              <CopyButton :value="cluster.primary_node_id" size="xs" aria-label="Copy primary node ID" />
            </div>
            <span class="sub-caption font-mono">
              checked {{ formatRelativeTime(cluster.checked_at) }}
            </span>
          </div>

          <div class="topo-arrow" aria-hidden="true">
            <BaseIcon name="arrow-right" :size="14" />
            <span class="font-mono">WAL</span>
          </div>

          <div class="topo-standbys">
            <div v-if="cluster.standby_node_ids.length === 0" class="sub-caption">
              No standby nodes registered
            </div>
            <div
              v-for="sid in cluster.standby_node_ids"
              :key="sid"
              class="topo-node topo-standby"
            >
              <span class="topo-role font-mono">STANDBY</span>
              <div class="topo-host-row">
                <span class="font-semibold font-mono">{{ hostnameFor(sid) }}</span>
                <CopyButton :value="sid" size="xs" aria-label="Copy standby node ID" />
              </div>
              <span class="sub-caption font-mono">{{ sid.slice(0, 8) }}</span>
            </div>
          </div>
        </div>

        <div v-if="isPgReplicationSnapshot(cluster.last_telemetry)" class="telemetry-panel">
          <div class="telemetry-kpis">
            <div class="kv-pill">
              <span class="kv-lbl">Current / Receive LSN</span>
              <span class="kv-val font-mono">
                {{ cluster.last_telemetry.current_or_receive_lsn }}
                <CopyButton :value="cluster.last_telemetry.current_or_receive_lsn" size="xs" aria-label="Copy LSN" />
              </span>
            </div>
            <div v-if="cluster.last_telemetry.replay_lsn" class="kv-pill">
              <span class="kv-lbl">Replay LSN</span>
              <span class="kv-val font-mono">
                {{ cluster.last_telemetry.replay_lsn }}
                <CopyButton :value="cluster.last_telemetry.replay_lsn" size="xs" aria-label="Copy Replay LSN" />
              </span>
            </div>
            <div class="kv-pill">
              <span class="kv-lbl">Replay Lag</span>
              <span class="kv-val font-mono tabular-nums">
                {{ formatBytes(cluster.last_telemetry.replay_lag_bytes) }}
                <span class="sub-caption">/ max {{ formatBytes(cluster.max_lag_bytes) }}</span>
              </span>
            </div>
            <div v-if="cluster.last_telemetry.pg_version" class="kv-pill">
              <span class="kv-lbl">PostgreSQL</span>
              <span class="kv-val font-mono">{{ cluster.last_telemetry.pg_version }}</span>
            </div>
          </div>

          <div class="lag-track" role="progressbar" :aria-valuenow="lagRatioPct(cluster.last_telemetry.replay_lag_bytes, cluster.max_lag_bytes)" aria-valuemin="0" aria-valuemax="100">
            <div
              class="lag-fill"
              :class="lagBarClass(cluster.last_telemetry.replay_lag_bytes, cluster.max_lag_bytes)"
              :style="{ width: `${lagRatioPct(cluster.last_telemetry.replay_lag_bytes, cluster.max_lag_bytes)}%` }"
            />
          </div>

          <div v-if="cluster.last_telemetry.replicas.length > 0" class="replicas-table">
            <div
              v-for="rep in cluster.last_telemetry.replicas"
              :key="`${rep.application_name}-${rep.client_addr ?? ''}`"
              class="replica-row font-mono"
            >
              <span>{{ rep.application_name }}</span>
              <span class="sub-caption">{{ rep.client_addr ?? '--' }}</span>
              <span class="badge badge-neutral">{{ rep.state }} · {{ rep.sync_state }}</span>
              <span class="tabular-nums">{{ formatBytes(rep.replay_lag_bytes) }} lag</span>
            </div>
          </div>
        </div>

        <div v-else-if="isPromotePgStandbyResult(cluster.last_telemetry)" class="promote-result-panel">
          <div class="promote-res-head">
            <span class="badge" :class="cluster.last_telemetry.promoted ? 'badge-agent' : 'badge-rose'">
              {{ cluster.last_telemetry.promoted ? 'Standby Promoted' : 'Promotion Failed' }}
            </span>
            <span v-if="cluster.last_telemetry.timeline_or_lsn" class="font-mono text-xs flex items-center gap-2">
              {{ cluster.last_telemetry.timeline_or_lsn }}
              <CopyButton :value="cluster.last_telemetry.timeline_or_lsn" size="xs" aria-label="Copy promoted LSN" />
            </span>
          </div>
          <p class="promote-res-msg">{{ cluster.last_telemetry.message }}</p>
        </div>

        <div v-else class="sub-caption">
          No replication snapshot captured yet — click Inspect to probe WAL receiver and pg_stat_replication.
        </div>

        <div v-if="cluster.last_error" class="alert-banner" role="alert">
          <BaseIcon name="lucide:alert-triangle" :size="15" />
          <span class="err-copy font-mono">{{ cluster.last_error }}</span>
        </div>
      </article>
    </div>
  </section>
</template>

<style scoped>
.pg-ha-stack { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.pg-ha-grid { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.pg-cluster-card { display: flex; flex-direction: column; gap: 12px; padding: 16px; min-width: 0; }
.pg-card-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.pg-title-block { display: flex; flex-direction: column; gap: 4px; min-width: 0; flex: 1; }
.pg-title-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.pg-name { margin: 0; font-size: var(--text-title-sm); font-weight: 600; color: var(--text-primary); }
.pg-meta-ids { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; font-size: 11px; color: var(--text-muted); min-width: 0; }
.meta-sep { opacity: 0.5; }
.pg-actions { display: inline-flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.topology-grid { display: grid; grid-template-columns: minmax(180px, 1fr) auto minmax(220px, 2fr); align-items: center; gap: 12px; padding: 12px; border-radius: var(--rounded-md); background-color: var(--bg-surface); border: 1px solid var(--color-border-subtle); }
.topo-node { display: flex; flex-direction: column; gap: 4px; padding: 8px 12px; border-radius: var(--rounded-sm); background-color: var(--bg-card); border: 1px solid var(--color-border-subtle); min-width: 0; }
.topo-primary { border-color: var(--color-primary); }
.topo-role { font-size: 10px; font-weight: 600; letter-spacing: 0.05em; color: var(--text-muted); }
.topo-host-row { display: inline-flex; align-items: center; gap: 8px; min-width: 0; font-size: 12px; color: var(--text-primary); }
.topo-arrow { display: inline-flex; align-items: center; gap: 4px; font-size: 11px; color: var(--text-muted); }
.topo-standbys { display: flex; flex-wrap: wrap; gap: 8px; min-width: 0; }
.telemetry-panel { display: flex; flex-direction: column; gap: 8px; padding-top: 4px; border-top: 1px solid var(--color-border-subtle); }
.telemetry-kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(170px, 100%), 1fr)); gap: 8px; }
.kv-pill { display: flex; flex-direction: column; gap: 4px; padding: 8px; border-radius: var(--rounded-sm); background-color: var(--bg-surface); border: 1px solid var(--color-border-subtle); }
.kv-lbl { font-size: 11px; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.04em; }
.kv-val { display: inline-flex; align-items: center; gap: 8px; font-size: 12px; color: var(--text-primary); font-weight: 600; }
.lag-track { width: 100%; height: 4px; border-radius: 999px; background-color: var(--surface-2); overflow: hidden; }
.lag-fill { height: 100%; transition: width 0.2s ease; }
.replicas-table { display: flex; flex-direction: column; gap: 4px; }
.replica-row { display: grid; grid-template-columns: minmax(110px, 1.2fr) minmax(90px, 1fr) auto auto; align-items: center; gap: 8px; font-size: 12px; padding: 4px 8px; border-radius: var(--rounded-sm); background-color: var(--bg-surface); }
.promote-result-panel { display: flex; flex-direction: column; gap: 4px; padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--bg-surface); border: 1px solid var(--color-border-subtle); }
.promote-res-head { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.promote-res-msg { margin: 0; font-size: 12px; color: var(--text-secondary); }
.err-copy { flex: 1; }
.sub-caption { font-size: 11px; color: var(--text-muted); }

@media (max-width: 1023.98px) {
  .topology-grid { grid-template-columns: minmax(0, 1fr); }
  .topo-arrow { justify-content: center; }
}

@media (max-width: 767.98px) {
  .replica-row { grid-template-columns: minmax(0, 1fr) auto; }
}
</style>
