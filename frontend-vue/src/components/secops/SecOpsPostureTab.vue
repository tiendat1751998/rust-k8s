<script setup lang="ts">
import { computed, onUnmounted, ref, useId } from 'vue';
import {
  SECOPS_SEVERITY,
  getHostSecOpsPosture,
  secOpsCategoryLabel,
  secOpsGradeBadgeClass,
  secOpsSeverityBadgeClass,
  type HostSecOpsPostureSnapshot,
  type SecOpsCheckFindingDto,
  type SecOpsNodeSummaryDto,
  type SecOpsSeverity,
} from '@/api/secops';
import { CAPABILITY, RESOURCE_KIND } from '@/api/iam';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import { capitalizeLabel, formatRelativeTime, isAbortError } from '@/utils/format';

const NODE_STATUS_VALUE = {
  ONLINE: 'online',
  DEGRADED: 'degraded',
  OFFLINE: 'offline',
} as const;

const SEVERITY_FILTER = {
  ALL: 'all',
  CRITICAL: SECOPS_SEVERITY.CRITICAL,
  WARNING: SECOPS_SEVERITY.WARNING,
  PASS: SECOPS_SEVERITY.PASS,
} as const;

type SeverityFilter = (typeof SEVERITY_FILTER)[keyof typeof SEVERITY_FILTER];

const SEVERITY_FILTER_OPTIONS: readonly { id: SeverityFilter; label: string }[] = [
  { id: SEVERITY_FILTER.ALL, label: 'All' },
  { id: SEVERITY_FILTER.CRITICAL, label: 'Critical' },
  { id: SEVERITY_FILTER.WARNING, label: 'Warning' },
  { id: SEVERITY_FILTER.PASS, label: 'Pass' },
];

interface FlattenedFindingRow {
  rowKey: string;
  nodeId: string;
  hostname: string;
  finding: SecOpsCheckFindingDto;
}

const props = defineProps<{
  nodes: SecOpsNodeSummaryDto[];
  loading: boolean;
}>();

const emit = defineEmits<{
  'node-rescanned': [nodeId: string, snapshot: HostSecOpsPostureSnapshot];
  'open-intrusion': [nodeId: string];
}>();

const auth = useAuthStore();
const uid = useId();
const searchInputId = `secops-cis-search-${uid}`;
const nodeFilterId = `secops-node-filter-${uid}`;

const severityFilter = ref<SeverityFilter>(SEVERITY_FILTER.ALL);
const selectedNodeFilter = ref<string>('all');
const searchQuery = ref('');
const rescanningNodeId = ref<string | null>(null);
const rescanError = ref<string | null>(null);
const rescanNotice = ref<string | null>(null);

let rescanCtrl: AbortController | null = null;
let rescanEpoch = 0;

function canRescanNode(nodeId: string): boolean {
  return auth.canAny([CAPABILITY.HOSTS_READ, CAPABILITY.SYSOPS_READ], {
    resourceKind: RESOURCE_KIND.NODE,
    resourceId: nodeId,
  });
}

function statusDotTone(status: string): 'online' | 'warning' | 'offline' | 'neutral' {
  if (status === NODE_STATUS_VALUE.ONLINE) return 'online';
  if (status === NODE_STATUS_VALUE.DEGRADED) return 'warning';
  if (status === NODE_STATUS_VALUE.OFFLINE) return 'offline';
  return 'neutral';
}

function scoreBarClass(score: number | null): string {
  if (score === null) return 'fill-neutral';
  if (score >= 90) return 'fill-emerald';
  if (score >= 75) return 'fill-sky';
  if (score >= 60) return 'fill-amber';
  return 'fill-rose';
}

const allFindings = computed<FlattenedFindingRow[]>(() => {
  const rows: FlattenedFindingRow[] = [];
  for (const node of props.nodes) {
    for (const finding of node.cis_checks) {
      rows.push({
        rowKey: `${node.node_id}:${finding.check_id}`,
        nodeId: node.node_id,
        hostname: node.hostname,
        finding,
      });
    }
  }
  const rank: Record<SecOpsSeverity, number> = {
    [SECOPS_SEVERITY.CRITICAL]: 0,
    [SECOPS_SEVERITY.WARNING]: 1,
    [SECOPS_SEVERITY.INFO]: 2,
    [SECOPS_SEVERITY.PASS]: 3,
  };
  return rows.sort(
    (a, b) =>
      (rank[a.finding.severity] ?? 9) - (rank[b.finding.severity] ?? 9) ||
      a.hostname.localeCompare(b.hostname) ||
      a.finding.check_id.localeCompare(b.finding.check_id),
  );
});

const severityCounts = computed<Record<SeverityFilter, number>>(() => {
  const counts: Record<SeverityFilter, number> = {
    [SEVERITY_FILTER.ALL]: allFindings.value.length,
    [SEVERITY_FILTER.CRITICAL]: 0,
    [SEVERITY_FILTER.WARNING]: 0,
    [SEVERITY_FILTER.PASS]: 0,
  };
  for (const row of allFindings.value) {
    if (row.finding.severity === SECOPS_SEVERITY.CRITICAL) counts[SEVERITY_FILTER.CRITICAL] += 1;
    else if (row.finding.severity === SECOPS_SEVERITY.WARNING) counts[SEVERITY_FILTER.WARNING] += 1;
    else if (row.finding.severity === SECOPS_SEVERITY.PASS) counts[SEVERITY_FILTER.PASS] += 1;
  }
  return counts;
});

const filteredFindings = computed<FlattenedFindingRow[]>(() => {
  const q = searchQuery.value.trim().toLowerCase();
  return allFindings.value.filter((row) => {
    if (selectedNodeFilter.value !== 'all' && row.nodeId !== selectedNodeFilter.value) return false;
    if (severityFilter.value !== SEVERITY_FILTER.ALL && row.finding.severity !== severityFilter.value) {
      return false;
    }
    if (!q) return true;
    return (
      row.hostname.toLowerCase().includes(q) ||
      row.finding.check_id.toLowerCase().includes(q) ||
      row.finding.title.toLowerCase().includes(q) ||
      row.finding.detail.toLowerCase().includes(q) ||
      row.finding.remediation_hint.toLowerCase().includes(q)
    );
  });
});

async function handleRescanNode(node: SecOpsNodeSummaryDto): Promise<void> {
  if (rescanningNodeId.value || !canRescanNode(node.node_id)) return;
  rescanEpoch += 1;
  const myEpoch = rescanEpoch;
  rescanCtrl?.abort();
  const ctrl = new AbortController();
  rescanCtrl = ctrl;
  rescanningNodeId.value = node.node_id;
  rescanError.value = null;
  rescanNotice.value = null;

  try {
    const res = await getHostSecOpsPosture(node.node_id, ctrl.signal);
    if (myEpoch !== rescanEpoch || ctrl.signal.aborted) return;
    emit('node-rescanned', node.node_id, res.data);
    rescanNotice.value = `Rescanned ${node.hostname}: score ${res.data.score}/100 (Grade ${res.data.grade}) · ${formatRelativeTime(res.data.scanned_at)}.`;
  } catch (err) {
    if (isAbortError(err) || myEpoch !== rescanEpoch) return;
    rescanError.value =
      err instanceof Error ? err.message : `Failed to rescan SecOps posture on ${node.hostname}.`;
  } finally {
    if (myEpoch === rescanEpoch) rescanningNodeId.value = null;
  }
}

onUnmounted(() => {
  rescanEpoch += 1;
  rescanCtrl?.abort();
  rescanCtrl = null;
});
</script>

<template>
  <section class="posture-stack" aria-label="Posture and CIS Compliance">
    <div v-if="rescanNotice" class="notice-banner" role="status">
      <span>{{ rescanNotice }}</span>
      <button type="button" class="btn btn-ghost btn-xs" @click="rescanNotice = null">Dismiss</button>
    </div>

    <div v-if="rescanError" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="15" />
      <span class="flex-1">{{ rescanError }}</span>
    </div>

    <div class="remediation-bar">
      <div class="remediation-copy">
        <BaseIcon name="shield-check" :size="15" />
        <span>Zero-SSH Remediation Shortcuts:</span>
      </div>
      <div class="remediation-links">
        <router-link to="/hosts" class="btn btn-secondary btn-xs" data-testid="secops-shortcut-hardening">
          <BaseIcon name="lock" :size="12" />
          <span>Host Security Hardening</span>
        </router-link>
        <router-link
          to="/automation?tab=fleet-sysops"
          class="btn btn-secondary btn-xs"
          data-testid="secops-shortcut-fleet-patch"
        >
          <BaseIcon name="wrench" :size="12" />
          <span>Fleet Security Patch</span>
        </router-link>
      </div>
    </div>

    <EmptyState
      v-if="!loading && nodes.length === 0"
      icon="shield"
      title="No managed hosts scanned"
      description="Enroll an edge agent or confirm hosts:read / sysops:read permissions to inspect host CIS posture."
      compact
    />

    <div v-else class="node-cards-grid" data-testid="secops-node-cards">
      <article
        v-for="node in nodes"
        :key="node.node_id"
        class="card node-score-card"
        :class="{ 'is-selected': selectedNodeFilter === node.node_id }"
        :data-testid="`secops-node-card-${node.hostname}`"
      >
        <div class="node-card-head">
          <button
            type="button"
            class="node-title-btn"
            @click="selectedNodeFilter = selectedNodeFilter === node.node_id ? 'all' : node.node_id"
          >
            <StatusDot :status="statusDotTone(node.status)" />
            <span class="font-mono node-hostname">{{ node.hostname }}</span>
          </button>
          <span class="badge font-mono" :class="secOpsGradeBadgeClass(node.grade)">
            {{ node.score !== null ? `${node.score}/100 · ${node.grade ?? '--'}` : 'Not Scanned' }}
          </span>
        </div>

        <div class="score-track" aria-hidden="true">
          <div
            class="score-fill"
            :class="scoreBarClass(node.score)"
            :style="{ width: `${Math.max(0, Math.min(100, node.score ?? 0))}%` }"
          />
        </div>

        <div class="node-chips">
          <span
            class="badge"
            :class="node.hardening_persisted ? 'badge-emerald' : 'badge-amber'"
          >
            {{ node.hardening_persisted ? 'Hardening Persisted' : 'Hardening Unpersisted' }}
          </span>
          <span
            class="badge font-mono"
            :class="(node.security_upgradable ?? 0) > 0 ? 'badge-amber' : 'badge-neutral'"
          >
            {{ node.security_upgradable ?? 0 }} sec patches
          </span>
          <span v-if="node.reboot_required" class="badge badge-rose">Reboot Required</span>
          <span
            v-if="node.privileged_containers.length > 0"
            class="badge badge-rose font-mono"
            :title="node.privileged_containers.join(', ')"
          >
            {{ node.privileged_containers.length }} priv container{{ node.privileged_containers.length === 1 ? '' : 's' }}
          </span>
          <span
            v-if="(node.active_ip_bans ?? 0) > 0"
            class="badge badge-sky font-mono"
          >
            {{ node.active_ip_bans }} active ban{{ node.active_ip_bans === 1 ? '' : 's' }}
          </span>
        </div>

        <div class="node-card-actions">
          <button
            v-if="canRescanNode(node.node_id)"
            type="button"
            class="btn btn-secondary btn-xs"
            :disabled="rescanningNodeId !== null || node.status === NODE_STATUS_VALUE.OFFLINE"
            @click="handleRescanNode(node)"
          >
            <span v-if="rescanningNodeId === node.node_id" class="spinner" aria-hidden="true" />
            <BaseIcon v-else name="refresh" :size="12" />
            <span>Rescan</span>
          </button>
          <button
            v-if="auth.can(CAPABILITY.SYSOPS_READ)"
            type="button"
            class="btn btn-ghost btn-xs"
            @click="emit('open-intrusion', node.node_id)"
          >
            <BaseIcon name="radar" :size="12" />
            <span>Intrusion Radar</span>
          </button>
        </div>
      </article>
    </div>

    <div class="findings-toolbar">
      <div class="segmented-control" role="tablist" aria-label="Filter CIS checks by severity">
        <button
          v-for="opt in SEVERITY_FILTER_OPTIONS"
          :key="opt.id"
          type="button"
          role="tab"
          class="segmented-btn"
          :class="{ 'is-active': severityFilter === opt.id }"
          :aria-selected="severityFilter === opt.id"
          :data-testid="`secops-filter-${opt.id}`"
          @click="severityFilter = opt.id"
        >
          {{ opt.label }} ({{ severityCounts[opt.id] }})
        </button>
      </div>

      <div class="findings-filters-right">
        <select
          :id="nodeFilterId"
          v-model="selectedNodeFilter"
          class="select select-sm node-select"
          aria-label="Filter findings by host"
        >
          <option value="all">All Hosts ({{ nodes.length }})</option>
          <option v-for="n in nodes" :key="n.node_id" :value="n.node_id">
            {{ n.hostname }}
          </option>
        </select>

        <input
          :id="searchInputId"
          v-model="searchQuery"
          type="search"
          class="input input-sm search-input"
          placeholder="Filter check ID, title, or hint..."
          aria-label="Search CIS checks"
        />
      </div>
    </div>

    <div class="table-scroll-wrapper" data-testid="secops-cis-table">
      <table class="operational-table">
        <thead>
          <tr>
            <th scope="col">Host</th>
            <th scope="col">Severity</th>
            <th scope="col">Check ID</th>
            <th scope="col">Category</th>
            <th scope="col">Finding &amp; Detail</th>
            <th scope="col">Zero-SSH Remediation</th>
          </tr>
        </thead>
        <tbody>
          <tr v-if="loading && allFindings.length === 0">
            <td colspan="6" class="empty-cell">Scanning fleet CIS posture...</td>
          </tr>
          <tr v-else-if="filteredFindings.length === 0">
            <td colspan="6" class="empty-cell">No CIS checks match the current filter.</td>
          </tr>
          <tr v-for="row in filteredFindings" :key="row.rowKey">
            <td class="font-mono">{{ row.hostname }}</td>
            <td>
              <span class="badge font-mono" :class="secOpsSeverityBadgeClass(row.finding.severity)">
                {{ capitalizeLabel(row.finding.severity) }}
              </span>
            </td>
            <td class="font-mono check-id-cell">{{ row.finding.check_id }}</td>
            <td>
              <span class="badge badge-neutral">{{ secOpsCategoryLabel(row.finding.category) }}</span>
            </td>
            <td class="detail-cell">
              <div class="finding-title">{{ row.finding.title }}</div>
              <div class="finding-sub">{{ row.finding.detail }}</div>
            </td>
            <td class="remediation-cell">
              <span class="finding-sub">{{ row.finding.remediation_hint }}</span>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </section>
</template>

<style scoped>
.posture-stack { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.notice-banner {
  display: flex; align-items: center; justify-content: space-between; gap: 8px;
  padding: 10px 14px; border-radius: var(--rounded-md);
  background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle);
  font-size: var(--text-caption); color: var(--text-primary);
}
.remediation-bar {
  display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap;
  padding: 10px 14px; border-radius: var(--rounded-md);
  background-color: var(--surface-1); border: 1px solid var(--color-border-subtle);
}
.remediation-copy {
  display: inline-flex; align-items: center; gap: 8px;
  font-size: var(--text-caption); font-weight: 600; color: var(--text-secondary);
}
.remediation-links { display: inline-flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.node-cards-grid {
  display: grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr)); gap: 12px;
}
.node-score-card {
  padding: 14px; display: flex; flex-direction: column; gap: 10px; min-width: 0;
}
.node-score-card.is-selected { border-color: var(--border-interactive-hover); }
.node-card-head {
  display: flex; align-items: center; justify-content: space-between; gap: 8px; min-width: 0;
}
.node-title-btn {
  display: inline-flex; align-items: center; gap: 8px; min-width: 0;
  border: 0; padding: 0; background: transparent; color: var(--text-primary); cursor: pointer;
  font-weight: 600; font-size: var(--text-body-sm);
}
.node-hostname { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.score-track {
  height: 6px; width: 100%; border-radius: var(--rounded-full);
  background-color: var(--bg-meter-track); overflow: hidden;
}
.score-fill { height: 100%; border-radius: var(--rounded-full); transition: width 0.2s ease; }
.fill-emerald { background: var(--fill-meter-emerald); }
.fill-sky { background: var(--fill-meter-sky); }
.fill-amber { background: var(--fill-meter-warning); }
.fill-rose { background: var(--fill-meter-danger); }
.fill-neutral { background-color: var(--text-muted); }
.node-chips { display: flex; flex-wrap: wrap; gap: 6px; }
.node-card-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-top: auto; }
.findings-toolbar {
  display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap;
}
.findings-filters-right { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.node-select { width: auto; min-width: 170px; }
.search-input { width: 240px; max-width: 100%; }
.check-id-cell { white-space: nowrap; font-size: 11px; color: var(--text-secondary); }
.detail-cell { max-width: 360px; }
.remediation-cell { max-width: 300px; }
.finding-title { font-weight: 600; color: var(--text-primary); margin-bottom: 2px; }
.finding-sub { font-size: 11px; color: var(--text-secondary); line-height: 1.4; }
.empty-cell { text-align: center; color: var(--text-muted); padding: 20px 12px; }
@media (max-width: 767.98px) {
  .search-input, .node-select { width: 100%; }
  .node-title-btn, .segmented-btn { min-height: 44px; }
}
</style>
