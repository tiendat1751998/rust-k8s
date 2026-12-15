<script setup lang="ts">
import type { HostSummaryDto } from '@/api/hosts';
import type { NodeMetricsSummary } from '@/api/telemetry';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import MetricBar from '@/components/common/MetricBar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import {
  computeRatioPct,
  formatMemoryPair,
  formatPct,
  formatRelativeTime,
  formatRttMs,
  runtimeBadgeClass,
  runtimeLabel,
} from '@/utils/format';

export type HostInventoryRow = HostSummaryDto & { cpu_pct: number | null };

const HOST_STATE = {
  ONLINE: 'online',
  OFFLINE: 'offline',
} as const;

const RUNTIME_KIND = {
  KUBERNETES: 'kubernetes',
} as const;

const MENU_UI = {
  content:
    'z-[60] min-w-[165px] bg-[var(--bg-elevated)] border border-[var(--color-border-strong)] shadow-[var(--shadow-elevated)]',
};

const hostColumns: TableColumn[] = [
  { key: 'hostname', label: 'Host / Agent', sortable: true },
  { key: 'tunnel_connected', label: 'Tunnel Endpoint', sortable: true },
  { key: 'status', label: 'Status', sortable: true },
  { key: 'runtime_kind', label: 'Runtime', sortable: true },
  { key: 'cpu_pct', label: 'CPU / Mem', mono: true, sortable: true },
  { key: 'tunnel_rtt_ms', label: 'RTT / Checked', mono: true, sortable: true },
  { key: 'actions', label: 'Actions', align: 'right' },
];

const props = defineProps<{
  rows: HostInventoryRow[];
  metricsByNode: Map<string, NodeMetricsSummary>;
  loading: boolean;
  error: string | null;
  viewMode: 'table' | 'cards';
  isAdmin: boolean;
  isOperatorOrHigher: boolean;
  canBypassFourEyes: boolean;
  openingPtyHostId: string | null;
  hasActiveFilters: boolean;
}>();

const emit = defineEmits<{
  retry: [];
  enroll: [];
  'clear-filters': [];
  inspect: [host: HostSummaryDto];
  rescue: [host: HostSummaryDto];
  telemetry: [host: HostSummaryDto];
  systemd: [host: HostSummaryDto];
  files: [host: HostSummaryDto];
  sysops: [host: HostSummaryDto];
  'open-pty': [host: HostSummaryDto];
  'tail-logs': [host: HostSummaryDto];
  drain: [host: HostSummaryDto];
  'rotate-token': [host: HostSummaryDto];
  delete: [host: HostSummaryDto];
}>();

const asHost = (row: Record<string, unknown>): HostSummaryDto =>
  row as unknown as HostSummaryDto;

function hostMetricSnapshot(host: HostSummaryDto): NodeMetricsSummary | null {
  if (host.status === HOST_STATE.OFFLINE) return null;
  return props.metricsByNode.get(host.id) ?? null;
}

function hostCpuValue(host: HostSummaryDto): number | null {
  return hostMetricSnapshot(host)?.cpu_pct ?? null;
}

function hostMemValue(host: HostSummaryDto): number | null {
  const m = hostMetricSnapshot(host);
  return m ? computeRatioPct(m.mem_used_bytes, m.mem_total_bytes) : null;
}

function hostDiskValue(host: HostSummaryDto): number | null {
  const m = hostMetricSnapshot(host);
  return m ? computeRatioPct(m.disk_used_bytes, m.disk_total_bytes) : null;
}

function formatHostMemPair(host: HostSummaryDto): string {
  const m = hostMetricSnapshot(host);
  return m ? formatMemoryPair(m.mem_used_bytes, m.mem_total_bytes) : '--';
}

function formatHostCpuMem(host: HostSummaryDto): string {
  const m = hostMetricSnapshot(host);
  if (!m || m.cpu_pct === null) return '--';
  return `${formatPct(m.cpu_pct)} · ${formatMemoryPair(m.mem_used_bytes, m.mem_total_bytes)}`;
}

function isHostPtyAvailable(host: HostSummaryDto): boolean {
  return Boolean(host.host_shell_enabled || (host.agent_shell_enabled && props.canBypassFourEyes));
}

function ptyDisabledTooltip(host: HostSummaryDto): string | undefined {
  if (!isHostPtyAvailable(host)) return 'Host PTY requires a signed host_pty capability lease on this node';
  return props.isAdmin ? undefined : 'Admin role required for Host PTY';
}

function hostMenuItems(host: HostSummaryDto) {
  const ptyDisabled = Boolean(ptyDisabledTooltip(host)) || props.openingPtyHostId === host.id;
  const items: { label: string; icon: string; disabled?: boolean; color?: 'error'; onSelect: () => void }[] = [
    { label: 'Rescue & Diagnostics', icon: 'lucide:stethoscope', onSelect: () => emit('rescue', host) },
    { label: 'Deep Telemetry', icon: 'lucide:cpu', onSelect: () => emit('telemetry', host) },
    { label: 'Systemd Services', icon: 'lucide:sliders-horizontal', onSelect: () => emit('systemd', host) },
    ...(props.isAdmin ? [{ label: 'Browse Files', icon: 'lucide:folder-open', onSelect: () => emit('files', host) }] : []),
    { label: 'System Ops', icon: 'lucide:wrench', onSelect: () => emit('sysops', host) },
    { label: 'Host PTY', icon: 'lucide:terminal', disabled: ptyDisabled, onSelect: () => emit('open-pty', host) },
    { label: 'Tail Logs', icon: 'lucide:scroll-text', onSelect: () => emit('tail-logs', host) },
  ];
  if (props.isOperatorOrHigher) {
    items.push({ label: 'Drain Node', icon: 'lucide:arrow-down-to-line', onSelect: () => emit('drain', host) });
  }
  if (props.isAdmin) {
    items.push({ label: 'Delete Host', icon: 'lucide:trash-2', color: 'error', onSelect: () => emit('delete', host) });
  }
  return [items];
}
</script>

<template>
  <OperationalTable
    :columns="hostColumns"
    :rows="(rows as unknown as Record<string, unknown>[])"
    :loading="loading"
    :error="error"
    :view-mode="viewMode"
    empty-title="No hosts enrolled"
    empty-description="Issue an enrollment token to connect an agent."
    @retry="emit('retry')"
  >
    <template #empty-actions>
      <button v-if="isAdmin" type="button" class="btn btn-secondary btn-sm" @click="emit('enroll')">Enroll Host</button>
      <button v-if="hasActiveFilters" type="button" class="btn btn-secondary btn-sm" @click="emit('clear-filters')">Clear Filters</button>
    </template>
    <template #cell-hostname="{ row }">
      <div class="host-cell">
        <button
          type="button"
          class="host-name-link font-semibold text-[var(--text-primary)]"
          :data-testid="`host-open-cockpit-${asHost(row).id}`"
          @click="emit('inspect', asHost(row))"
        >
          {{ asHost(row).hostname }}
        </button>
        <div class="host-id-row font-mono" @click.stop>
          <span class="sub-caption">{{ asHost(row).os_arch ?? '--' }} · {{ asHost(row).agent_version ?? '--' }} · {{ asHost(row).id.slice(0, 8) }}</span>
          <CopyButton :value="asHost(row).id" size="xs" aria-label="Copy node ID" />
        </div>
      </div>
    </template>
    <template #cell-tunnel_connected>
      <div class="tunnel-cell">
        <span class="font-medium text-[var(--text-primary)]">Outbound WSS</span>
        <span class="sub-caption font-mono">0 inbound · :9100 local</span>
      </div>
    </template>
    <template #cell-status="{ row }"><StatusDot :status="asHost(row).status" /></template>
    <template #cell-runtime_kind="{ row }">
      <span class="badge font-mono" :class="runtimeBadgeClass(asHost(row).runtime_kind)">{{ runtimeLabel(asHost(row).runtime_kind) }}</span>
    </template>
    <template #cell-cpu_pct="{ row }">
      <div class="host-metrics-stack">
        <div class="host-metric-row">
          <span class="host-metric-tag font-mono">CPU</span>
          <MetricBar :value="hostCpuValue(asHost(row))" :segments="5" :show-value="false" :label="`CPU usage for ${asHost(row).hostname}`" />
          <span class="host-metric-val font-mono tabular-nums">{{ formatPct(hostCpuValue(asHost(row))) }}</span>
        </div>
        <div class="host-metric-row">
          <span class="host-metric-tag font-mono">MEM</span>
          <MetricBar :value="hostMemValue(asHost(row))" :tone="(hostMemValue(asHost(row)) ?? 0) >= 70 ? 'auto' : 'emerald'" :segments="5" :show-value="false" :label="`Memory usage for ${asHost(row).hostname}`" />
          <span class="host-metric-val font-mono tabular-nums">{{ formatHostMemPair(asHost(row)) }}</span>
        </div>
      </div>
    </template>
    <template #cell-tunnel_rtt_ms="{ row }">
      {{ asHost(row).status === HOST_STATE.OFFLINE ? '--' : `${formatRttMs(asHost(row).tunnel_rtt_ms)} · ${formatRelativeTime(asHost(row).checked_at)}` }}
    </template>
    <template #cell-actions="{ row }">
      <div class="row-actions">
        <button
          v-if="asHost(row).runtime_kind === RUNTIME_KIND.KUBERNETES || asHost(row).status !== HOST_STATE.ONLINE"
          type="button"
          class="btn btn-secondary btn-xs"
          data-testid="host-rescue-btn"
          @click="emit('rescue', asHost(row))"
        >
          Rescue
        </button>
        <button type="button" class="btn btn-secondary btn-xs" @click="emit('inspect', asHost(row))">Inspect</button>
        <button
          v-if="isAdmin"
          type="button"
          class="btn btn-secondary btn-xs icon-btn"
          data-testid="host-rotate-token-btn"
          title="Rotate Token"
          aria-label="Rotate Token"
          @click="emit('rotate-token', asHost(row))"
        >
          <BaseIcon name="key-round" :size="13" />
        </button>
        <UDropdownMenu
          :items="hostMenuItems(asHost(row))"
          :content="{ align: 'end', sideOffset: 6 }"
          :ui="MENU_UI"
        >
          <button
            type="button"
            class="btn btn-secondary btn-xs icon-btn"
            :aria-label="`Actions for ${asHost(row).hostname}`"
            :data-testid="`host-actions-menu-${asHost(row).id}`"
          >
            <BaseIcon name="lucide:more-vertical" :size="14" />
          </button>
        </UDropdownMenu>
      </div>
    </template>
    <template #mobile-card="{ row }">
      <div class="m-head">
        <div class="m-title-block">
          <span class="font-semibold truncate">{{ asHost(row).hostname }}</span>
          <span class="sub-caption font-mono">{{ asHost(row).os_arch ?? '--' }} · {{ runtimeLabel(asHost(row).runtime_kind) }}</span>
        </div>
        <StatusDot :status="asHost(row).status" />
      </div>
      <div class="m-metrics-grid">
        <div class="m-metric-tile">
          <span class="m-metric-lbl font-mono">CPU</span>
          <MetricBar :value="hostCpuValue(asHost(row))" :segments="5" label="CPU" show-value />
        </div>
        <div class="m-metric-tile">
          <span class="m-metric-lbl font-mono">Memory</span>
          <MetricBar :value="hostMemValue(asHost(row))" :segments="5" label="Memory" show-value />
        </div>
        <div class="m-metric-tile">
          <span class="m-metric-lbl font-mono">Disk</span>
          <MetricBar :value="hostDiskValue(asHost(row))" :segments="5" label="Disk" show-value />
        </div>
      </div>
      <div class="m-meta font-mono">
        <span>{{ formatHostCpuMem(asHost(row)) }}</span>
        <span>{{ asHost(row).status === HOST_STATE.OFFLINE ? '--' : formatRttMs(asHost(row).tunnel_rtt_ms) }}</span>
      </div>
      <div class="row-actions mobile-card-actions">
        <button type="button" class="btn btn-secondary btn-xs" @click="emit('inspect', asHost(row))">Inspect</button>
        <button v-if="asHost(row).runtime_kind === RUNTIME_KIND.KUBERNETES || asHost(row).status !== HOST_STATE.ONLINE" type="button" class="btn btn-secondary btn-xs" @click="emit('rescue', asHost(row))">Rescue</button>
        <button v-if="isAdmin" type="button" class="btn btn-secondary btn-xs" @click="emit('rotate-token', asHost(row))">Rotate Token</button>
        <button type="button" class="btn btn-secondary btn-xs" :disabled="Boolean(ptyDisabledTooltip(asHost(row)))" :title="ptyDisabledTooltip(asHost(row))" @click="emit('open-pty', asHost(row))">Host PTY</button>
        <button v-if="isOperatorOrHigher" type="button" class="btn btn-secondary btn-xs" @click="emit('drain', asHost(row))">Drain</button>
      </div>
    </template>
  </OperationalTable>
</template>

<style scoped>
.host-cell, .tunnel-cell { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.host-name-link {
  border: 0;
  padding: 0;
  background: transparent;
  text-align: left;
  cursor: pointer;
}
.host-name-link:hover { color: var(--color-primary); text-decoration: underline; }
.host-id-row { display: inline-flex; align-items: center; gap: 8px; min-width: 0; }
.host-metrics-stack { display: flex; flex-direction: column; gap: 6px; min-width: 196px; }
.host-metric-row { display: grid; grid-template-columns: 28px minmax(64px, 1fr) auto; align-items: center; gap: 8px; }
.host-metric-tag { font-size: 10px; font-weight: 600; letter-spacing: 0.04em; color: var(--text-muted); }
.host-metric-val { min-width: 74px; font-size: 11px; color: var(--text-secondary); white-space: nowrap; text-align: right; }
.sub-caption { font-size: 11px; color: var(--text-muted); }
.row-actions { display: inline-flex; align-items: center; gap: 8px; justify-content: flex-end; flex-wrap: nowrap; }
.mobile-card-actions { flex-wrap: wrap; justify-content: flex-start; padding-top: 4px; }
.m-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 8px; }
.m-title-block { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.m-metrics-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 8px; min-width: 0; }
.m-metric-tile {
  padding: 8px 12px;
  border-radius: var(--rounded-md);
  background-color: var(--surface-1);
  border: 1px solid var(--color-border-subtle);
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}
.m-metric-lbl { font-size: 10px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; color: var(--text-muted); }
.m-meta { display: flex; flex-wrap: wrap; gap: 8px 12px; font-size: var(--text-caption); color: var(--text-secondary); }
@media (max-width: 479.98px) {
  .m-metrics-grid { grid-template-columns: minmax(0, 1fr); }
}
</style>
