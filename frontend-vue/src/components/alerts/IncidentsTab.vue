<script setup lang="ts">
import { computed } from 'vue';
import type { AlertSeverity, IncidentDto, IncidentStatus } from '@/api/alerts';
import BaseIcon from '@/components/common/BaseIcon.vue';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import { formatRelativeTime, formatUtcTimestamp } from '@/utils/format';

const props = withDefaults(
  defineProps<{
    incidents: IncidentDto[];
    hostNames: Map<string, string>;
    loading: boolean;
    error: string | null;
    hasMore: boolean;
    busyId: string | null;
    isOperatorOrHigher: boolean;
    search: string;
    statusFilter: 'all' | IncidentStatus;
    severityFilter: 'all' | AlertSeverity;
    selectedId?: string | null;
  }>(),
  {
    selectedId: null,
  },
);

const emit = defineEmits<{
  'update:search': [value: string];
  'update:statusFilter': [value: 'all' | IncidentStatus];
  'update:severityFilter': [value: 'all' | AlertSeverity];
  select: [incident: IncidentDto];
  ack: [incident: IncidentDto];
  resolve: [incident: IncidentDto];
  inspect: [incident: IncidentDto];
  retry: [];
  'load-more': [];
}>();

const filteredIncidents = computed(() => {
  const q = props.search.trim().toLowerCase();
  return props.incidents.filter((inc) => {
    if (props.statusFilter !== 'all' && inc.status !== props.statusFilter) return false;
    if (props.severityFilter !== 'all' && inc.severity !== props.severityFilter) return false;
    if (!q) return true;
    const nodeText = inc.node_id ? (props.hostNames.get(inc.node_id) ?? inc.node_id) : '';
    return (
      inc.title.toLowerCase().includes(q) ||
      inc.summary.toLowerCase().includes(q) ||
      nodeText.toLowerCase().includes(q)
    );
  });
});

const selectedIncident = computed<IncidentDto | null>(() => {
  if (filteredIncidents.value.length === 0) return null;
  if (props.selectedId) {
    const matched = filteredIncidents.value.find((inc) => inc.id === props.selectedId);
    if (matched) return matched;
  }
  return filteredIncidents.value[0] ?? null;
});

const hasActiveFilters = computed(
  () =>
    props.search.trim() !== '' ||
    props.statusFilter !== 'all' ||
    props.severityFilter !== 'all',
);

function clearFilters(): void {
  emit('update:search', '');
  emit('update:statusFilter', 'all');
  emit('update:severityFilter', 'all');
}

function nodeLabel(nodeId: string | null): string {
  if (!nodeId) return 'workspace';
  return props.hostNames.get(nodeId) ?? nodeId.slice(0, 8);
}

function severityBadgeClass(sev: AlertSeverity): string {
  if (sev === 'critical') return 'badge-rose';
  if (sev === 'warning') return 'badge-amber';
  return 'badge-neutral';
}

function isAckDisabled(inc: IncidentDto): boolean {
  return !props.isOperatorOrHigher || inc.status !== 'open' || props.busyId === inc.id;
}

function isResolveDisabled(inc: IncidentDto): boolean {
  return !props.isOperatorOrHigher || inc.status === 'resolved' || props.busyId === inc.id;
}
</script>

<template>
  <div class="tab-stack">
    <FilterToolbar
      :search="search"
      search-placeholder="Search incidents..."
      @update:search="emit('update:search', $event)"
    >
      <template #filters>
        <div class="segmented-control" role="group" aria-label="Incident status filter">
          <button
            v-for="st in (['all', 'open', 'acknowledged', 'resolved'] as const)"
            :key="st"
            type="button"
            class="segmented-btn"
            :class="{ 'is-active': statusFilter === st }"
            @click="emit('update:statusFilter', st)"
          >
            {{ st === 'all' ? 'All' : st }}
          </button>
        </div>

        <select
          :value="severityFilter"
          class="select select-sm sev-sel"
          aria-label="Severity filter"
          @change="emit('update:severityFilter', ($event.target as HTMLSelectElement).value as 'all' | AlertSeverity)"
        >
          <option value="all">All Severities</option>
          <option value="critical">critical</option>
          <option value="warning">warning</option>
          <option value="info">info</option>
        </select>
      </template>
    </FilterToolbar>

    <div v-if="error && filteredIncidents.length === 0" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" />
      <span class="err-copy">{{ error }}</span>
      <button type="button" class="btn btn-secondary btn-xs" @click="emit('retry')">Retry</button>
    </div>

    <div v-else-if="loading && filteredIncidents.length === 0" class="card skeleton-panel" aria-busy="true">
      <div v-for="n in 4" :key="n" class="skeleton-row" />
    </div>

    <div v-else-if="filteredIncidents.length === 0" class="card empty-panel">
      <div class="nominal-empty">
        <StatusDot status="online" label="All systems nominal — 0 active incidents" />
        <p class="nominal-sub">
          {{
            hasActiveFilters
              ? 'No incidents match the active filter criteria.'
              : 'No threshold rules have triggered an open incident.'
          }}
        </p>
        <button
          v-if="hasActiveFilters"
          type="button"
          class="btn btn-secondary btn-xs"
          @click="clearFilters"
        >
          Reset Filters
        </button>
      </div>
    </div>

    <div v-else class="incidents-master-detail">
      <div class="incidents-master-column">
        <section class="card incidents-master-pane" aria-label="Incidents master list">
          <ul class="incidents-master-list">
            <li
              v-for="inc in filteredIncidents"
              :key="inc.id"
              class="incident-master-item"
              :class="{ 'is-selected': selectedIncident?.id === inc.id }"
            >
              <button
                type="button"
                class="incident-item-trigger"
                :data-testid="`incident-item-${inc.id}`"
                :aria-current="selectedIncident?.id === inc.id ? 'true' : undefined"
                @click="emit('select', inc)"
              >
                <div class="item-top-row">
                  <span class="badge font-mono" :class="severityBadgeClass(inc.severity)">
                    {{ inc.severity }}
                  </span>
                  <StatusDot :status="inc.status" />
                </div>
                <span class="incident-item-title font-semibold">{{ inc.title }}</span>
                <div class="item-meta-row font-mono">
                  <span class="truncate">{{ nodeLabel(inc.node_id) }}</span>
                  <span class="item-time">{{ formatRelativeTime(inc.opened_at) }}</span>
                </div>
              </button>
              <button
                type="button"
                class="btn btn-ghost btn-xs incident-inspect-btn"
                data-testid="incident-inspect-btn"
                :aria-label="`Inspect ${inc.title}`"
                @click="emit('inspect', inc)"
              >
                Inspect
              </button>
            </li>
          </ul>
        </section>

        <div v-if="hasMore" class="load-more-row">
          <button type="button" class="btn btn-secondary btn-sm" :disabled="loading" @click="emit('load-more')">
            Load More Incidents
          </button>
        </div>
      </div>

      <article
        v-if="selectedIncident"
        class="card incident-detail-pane"
        aria-label="Selected incident details"
      >
        <header class="detail-header">
          <div class="detail-badges">
            <span class="badge font-mono" :class="severityBadgeClass(selectedIncident.severity)">
              {{ selectedIncident.severity }}
            </span>
            <StatusDot :status="selectedIncident.status" />
          </div>
          <h2 class="detail-title">{{ selectedIncident.title }}</h2>
        </header>

        <div class="detail-actions">
          <button
            type="button"
            class="btn btn-secondary btn-sm"
            data-testid="incident-ack-btn"
            :disabled="isAckDisabled(selectedIncident)"
            @click="emit('ack', selectedIncident)"
          >
            Acknowledge
          </button>
          <button
            type="button"
            class="btn btn-primary btn-sm"
            data-testid="incident-resolve-btn"
            :disabled="isResolveDisabled(selectedIncident)"
            @click="emit('resolve', selectedIncident)"
          >
            Resolve
          </button>
          <router-link
            :to="selectedIncident.node_id ? { path: '/logs', query: { node: selectedIncident.node_id } } : { path: '/logs' }"
            class="btn btn-secondary btn-sm"
            data-testid="incident-logs-link"
          >
            <BaseIcon name="logs" :size="14" />
            <span>View Target Logs</span>
          </router-link>
        </div>

        <section class="detail-summary">
          <h3 class="section-cap font-mono">SUMMARY</h3>
          <p class="summary-text">{{ selectedIncident.summary }}</p>
        </section>

        <dl class="kv-grid">
          <div class="kv-row">
            <dt>Incident ID</dt>
            <dd class="font-mono">{{ selectedIncident.id }}</dd>
          </div>
          <div class="kv-row">
            <dt>Rule ID</dt>
            <dd class="font-mono">{{ selectedIncident.rule_id ?? '--' }}</dd>
          </div>
          <div class="kv-row">
            <dt>Target Node</dt>
            <dd class="font-mono">{{ nodeLabel(selectedIncident.node_id) }}</dd>
          </div>
          <div class="kv-row">
            <dt>Fingerprint</dt>
            <dd class="font-mono">{{ selectedIncident.fingerprint }}</dd>
          </div>
          <div class="kv-row">
            <dt>Fired At</dt>
            <dd class="font-mono">{{ formatUtcTimestamp(selectedIncident.opened_at) }}</dd>
          </div>
          <div class="kv-row">
            <dt>Acknowledged By</dt>
            <dd class="font-mono">{{ selectedIncident.acknowledged_by ?? '--' }}</dd>
          </div>
          <div class="kv-row">
            <dt>Resolved At</dt>
            <dd class="font-mono">{{ formatUtcTimestamp(selectedIncident.resolved_at) }}</dd>
          </div>
        </dl>
      </article>
    </div>
  </div>
</template>

<style scoped>
.tab-stack { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.sev-sel { width: auto; min-width: 130px; max-width: 100%; }
.err-copy { flex: 1; }
.skeleton-panel { padding: 12px; display: flex; flex-direction: column; gap: 10px; }
.skeleton-row { height: 28px; border-radius: var(--rounded-sm); background-color: var(--color-surface-inset); }
.empty-panel { padding: 28px 16px; text-align: center; }
.nominal-empty { display: flex; flex-direction: column; align-items: center; gap: 8px; }
.nominal-sub { font-size: var(--text-caption); color: var(--text-muted); }

.incidents-master-detail {
  display: grid;
  grid-template-columns: minmax(320px, 400px) minmax(0, 1fr);
  gap: 14px;
  align-items: start;
  min-width: 0;
}

.incidents-master-column {
  display: flex;
  flex-direction: column;
  gap: 10px;
  min-width: 0;
}

.incidents-master-pane {
  max-height: calc(100dvh - 300px);
  overflow-y: auto;
  min-width: 0;
}

.incidents-master-list {
  list-style: none;
  margin: 0;
  padding: 6px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.incident-master-item {
  display: flex;
  align-items: center;
  gap: 6px;
  border-radius: var(--rounded-md);
  border: 1px solid transparent;
  transition: background-color 0.12s ease, border-color 0.12s ease;
  min-width: 0;
}

.incident-master-item:hover {
  background-color: var(--bg-card-hover);
}

.incident-master-item.is-selected {
  background-color: var(--color-primary-subtle);
  border-color: var(--color-border-strong);
  box-shadow: inset 2px 0 0 var(--color-primary);
}

.incident-item-trigger {
  flex: 1;
  min-width: 0;
  padding: 10px 10px;
  border: 0;
  border-radius: var(--rounded-md);
  background: transparent;
  color: inherit;
  text-align: left;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.incident-item-trigger:focus-visible {
  outline-offset: -2px;
}

.item-top-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.incident-item-title {
  font-size: var(--text-body-sm);
  color: var(--text-primary);
  line-height: 1.35;
  display: -webkit-box;
  -webkit-line-clamp: 2;
  -webkit-box-orient: vertical;
  overflow: hidden;
  overflow-wrap: anywhere;
}

.item-meta-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 11px;
  color: var(--text-muted);
  min-width: 0;
}

.item-time {
  flex-shrink: 0;
}

.incident-inspect-btn {
  display: none;
  flex-shrink: 0;
  margin-right: 6px;
}

.incident-detail-pane {
  position: sticky;
  top: calc(var(--topbar-height) + 16px);
  padding: 18px;
  display: flex;
  flex-direction: column;
  gap: 16px;
  min-width: 0;
}

.detail-header {
  display: flex;
  flex-direction: column;
  gap: 8px;
  min-width: 0;
}

.detail-badges {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.detail-title {
  font-size: var(--text-title-md);
  font-weight: 600;
  line-height: 1.3;
  color: var(--text-primary);
  overflow-wrap: anywhere;
}

.detail-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.detail-summary {
  padding: 12px;
  border-radius: var(--rounded-md);
  background-color: var(--color-surface-inset);
  border: 1px solid var(--color-border-subtle);
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.section-cap {
  font-size: 11px;
  color: var(--text-muted);
  font-weight: 600;
  letter-spacing: 0.04em;
}

.summary-text {
  font-size: var(--text-body-sm);
  color: var(--text-primary);
  overflow-wrap: anywhere;
}

.kv-grid {
  margin: 0;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.kv-row {
  display: flex;
  justify-content: space-between;
  gap: 12px;
  padding-bottom: 6px;
  border-bottom: 1px solid var(--color-border-subtle);
  font-size: var(--text-caption);
}

.kv-row:last-child {
  border-bottom: 0;
  padding-bottom: 0;
}

.kv-row dt {
  color: var(--text-muted);
  flex-shrink: 0;
}

.kv-row dd {
  margin: 0;
  color: var(--text-primary);
  text-align: right;
  word-break: break-all;
}

.load-more-row {
  display: flex;
  justify-content: center;
}

@media (max-width: 1023.98px) {
  .incidents-master-detail {
    grid-template-columns: 1fr;
  }

  .incidents-master-pane {
    max-height: none;
    overflow-y: visible;
  }

  .incident-detail-pane {
    display: none;
  }

  .incident-inspect-btn {
    display: inline-flex;
  }
}

@media (max-width: 767.98px) {
  .incident-item-trigger {
    min-height: 44px;
  }

  .incident-inspect-btn {
    min-height: 44px;
    padding: 0 12px;
  }

  .segmented-btn {
    min-height: 32px;
  }
}
</style>
