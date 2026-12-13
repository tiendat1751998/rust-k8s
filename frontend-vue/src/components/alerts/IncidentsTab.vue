<script setup lang="ts">
import { computed } from 'vue';
import { formatIncidentDuration, type AlertSeverity, type IncidentDto, type IncidentStatus } from '@/api/alerts';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import IncidentRcaPanel from '@/components/alerts/IncidentRcaPanel.vue';
import { capitalizeLabel, formatActorReference, formatRelativeTime, formatUtcTimestamp } from '@/utils/format';
import { PAGE_SELECT_UI } from '@/utils/selectUi';

const auth = useAuthStore();

const SEVERITY_FILTER_ITEMS: { label: string; value: 'all' | AlertSeverity }[] = [
  { label: 'All Severities', value: 'all' },
  { label: 'Critical', value: 'critical' },
  { label: 'Warning', value: 'warning' },
  { label: 'Info', value: 'info' },
];

const STATUS_FILTER_OPTIONS: { value: 'all' | IncidentStatus; label: string }[] = [
  { value: 'all', label: 'All' },
  { value: 'open', label: 'Open' },
  { value: 'acknowledged', label: 'Acknowledged' },
  { value: 'resolved', label: 'Resolved' },
];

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
    rulesCount?: number;
  }>(),
  {
    selectedId: null,
    rulesCount: undefined,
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
  'create-rule': [];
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

const noRulesConfigured = computed(
  () => !hasActiveFilters.value && props.rulesCount === 0,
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

function ackActor(actorId: string | null) {
  return formatActorReference(actorId, auth.user);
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
            v-for="st in STATUS_FILTER_OPTIONS"
            :key="st.value"
            type="button"
            class="segmented-btn"
            :class="{ 'is-active': statusFilter === st.value }"
            @click="emit('update:statusFilter', st.value)"
          >
            {{ st.label }}
          </button>
        </div>

        <USelect
          :model-value="severityFilter"
          :items="SEVERITY_FILTER_ITEMS"
          value-key="value"
          label-key="label"
          size="sm"
          class="sev-sel"
          :ui="{ ...PAGE_SELECT_UI }"
          aria-label="Severity filter"
          data-testid="incident-severity-filter"
          @update:model-value="emit('update:severityFilter', ($event ?? 'all') as 'all' | AlertSeverity)"
        />
      </template>
    </FilterToolbar>

    <div v-if="error && filteredIncidents.length === 0" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" />
      <span class="err-copy">{{ error }}</span>
      <button type="button" class="btn btn-secondary btn-xs" @click="emit('retry')">Retry</button>
    </div>

    <div v-else-if="loading && filteredIncidents.length === 0" class="card skeleton-panel" aria-busy="true">
      <USkeleton v-for="n in 4" :key="n" class="h-7 w-full rounded-md bg-[var(--bg-tonal-subtle)]" />
    </div>

    <EmptyState
      v-else-if="filteredIncidents.length === 0"
      :icon="noRulesConfigured ? 'bell' : 'shield'"
      :title="noRulesConfigured ? 'No alert rules configured yet' : 'All systems nominal — 0 active incidents'"
      :description="
        hasActiveFilters
          ? 'No incidents match active filters.'
          : noRulesConfigured
            ? 'Create a threshold alert rule to monitor CPU, memory, disk, or offline hosts.'
            : 'No threshold rules triggered.'
      "
    >
      <template #actions>
        <button
          v-if="hasActiveFilters"
          type="button"
          class="btn btn-secondary btn-xs"
          @click="clearFilters"
        >
          Reset Filters
        </button>
        <button
          v-else-if="noRulesConfigured && isOperatorOrHigher"
          type="button"
          class="btn btn-primary btn-sm"
          data-testid="incidents-create-first-rule-btn"
          @click="emit('create-rule')"
        >
          <BaseIcon name="plus" :size="14" />
          <span>Create First Rule</span>
        </button>
        <StatusDot v-else-if="noRulesConfigured" status="neutral" label="No alert rules configured" />
        <StatusDot v-else status="online" label="Threshold monitoring active" />
      </template>
    </EmptyState>

    <div v-else class="incidents-master-detail">
      <div class="incidents-master-column">
        <section class="incidents-master-pane" aria-label="Incidents master list">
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
                  <div class="item-badge-group">
                    <span class="badge" :class="severityBadgeClass(inc.severity)">
                      {{ capitalizeLabel(inc.severity) }}
                    </span>
                    <span
                      v-if="inc.escalated_at"
                      class="badge badge-amber font-mono"
                      data-testid="incident-escalated-badge"
                      :title="`Escalated at ${formatUtcTimestamp(inc.escalated_at)}`"
                    >
                      Escalated
                    </span>
                    <span
                      v-if="inc.auto_resolved"
                      class="badge badge-emerald font-mono"
                      data-testid="incident-auto-resolved-badge"
                    >
                      Auto-Resolved
                    </span>
                    <span
                      v-if="inc.duration_secs !== null && inc.duration_secs !== undefined"
                      class="badge badge-neutral font-mono"
                      data-testid="incident-duration-pill"
                    >
                      {{ formatIncidentDuration(inc.duration_secs) }}
                    </span>
                  </div>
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
        class="incident-detail-pane"
        aria-label="Selected incident details"
      >
        <header class="detail-header">
          <div class="detail-badges">
            <span class="badge" :class="severityBadgeClass(selectedIncident.severity)">
              {{ capitalizeLabel(selectedIncident.severity) }}
            </span>
            <span
              v-if="selectedIncident.escalated_at"
              class="badge badge-amber font-mono"
              data-testid="incident-escalated-badge"
              :title="`Escalated at ${formatUtcTimestamp(selectedIncident.escalated_at)}`"
            >
              Escalated
            </span>
            <span
              v-if="selectedIncident.auto_resolved"
              class="badge badge-emerald font-mono"
              data-testid="incident-detail-auto-resolved-badge"
            >
              Auto-Resolved
            </span>
            <span
              v-if="selectedIncident.duration_secs !== null && selectedIncident.duration_secs !== undefined"
              class="badge badge-neutral font-mono"
              data-testid="incident-detail-duration-pill"
            >
              Duration: {{ formatIncidentDuration(selectedIncident.duration_secs) }}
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
            <dd class="font-mono" :title="selectedIncident.id">{{ selectedIncident.id }}</dd>
          </div>
          <div class="kv-row">
            <dt>Rule ID</dt>
            <dd class="font-mono" :title="selectedIncident.rule_id ?? undefined">{{ selectedIncident.rule_id ?? '--' }}</dd>
          </div>
          <div class="kv-row">
            <dt>Target Node</dt>
            <dd class="font-mono">{{ nodeLabel(selectedIncident.node_id) }}</dd>
          </div>
          <div class="kv-row">
            <dt>Fingerprint</dt>
            <dd class="font-mono fp-copy-wrap">
              <span>{{ selectedIncident.fingerprint }}</span>
              <CopyButton
                :value="selectedIncident.fingerprint"
                size="xs"
                aria-label="Copy incident fingerprint"
              />
            </dd>
          </div>
          <div class="kv-row">
            <dt>Fired At</dt>
            <dd class="font-mono">{{ formatUtcTimestamp(selectedIncident.opened_at) }}</dd>
          </div>
          <div v-if="selectedIncident.escalated_at" class="kv-row">
            <dt>Escalated At</dt>
            <dd class="font-mono">{{ formatUtcTimestamp(selectedIncident.escalated_at) }}</dd>
          </div>
          <div class="kv-row">
            <dt>Acknowledged By</dt>
            <dd class="font-mono" :title="ackActor(selectedIncident.acknowledged_by).title">
              <span v-if="ackActor(selectedIncident.acknowledged_by).isShortBadge" class="badge badge-neutral font-mono">
                {{ ackActor(selectedIncident.acknowledged_by).text }}
              </span>
              <template v-else>{{ ackActor(selectedIncident.acknowledged_by).text }}</template>
            </dd>
          </div>
          <div class="kv-row">
            <dt>Resolved At</dt>
            <dd class="font-mono">{{ formatUtcTimestamp(selectedIncident.resolved_at) }}</dd>
          </div>
          <div v-if="selectedIncident.duration_secs !== null && selectedIncident.duration_secs !== undefined" class="kv-row">
            <dt>Duration</dt>
            <dd class="font-mono">{{ formatIncidentDuration(selectedIncident.duration_secs) }}</dd>
          </div>
          <div v-if="selectedIncident.resolved_value !== null && selectedIncident.resolved_value !== undefined" class="kv-row">
            <dt>Resolved Value</dt>
            <dd class="font-mono">{{ selectedIncident.resolved_value }}</dd>
          </div>
          <div v-if="selectedIncident.recovery_streak" class="kv-row">
            <dt>Recovery Streak</dt>
            <dd class="font-mono">{{ selectedIncident.recovery_streak }} cycles</dd>
          </div>
        </dl>

        <IncidentRcaPanel
          :incident="selectedIncident"
          :is-operator-or-higher="isOperatorOrHigher"
        />
      </article>
    </div>
  </div>
</template>

<style scoped>
.tab-stack { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.sev-sel { width: auto; min-width: 130px; max-width: 100%; }
.err-copy { flex: 1; }
.skeleton-panel { padding: 16px; display: flex; flex-direction: column; gap: 12px; border-radius: var(--rounded-xl); }

.incidents-master-detail {
  display: grid;
  grid-template-columns: minmax(320px, 390px) minmax(0, 1fr);
  align-items: stretch;
  min-width: 0;
  background-color: var(--bg-card);
  border: 1px solid var(--color-border-subtle);
  border-radius: var(--rounded-xl);
  box-shadow: var(--shadow-card-specular);
  overflow: hidden;
}

.incidents-master-column {
  display: flex;
  flex-direction: column;
  gap: 8px;
  min-width: 0;
  background-color: var(--surface-1);
  border-right: 1px solid var(--color-border-subtle);
}

.incidents-master-pane {
  max-height: calc(100dvh - 300px);
  overflow-y: auto;
  min-width: 0;
}

.incidents-master-list {
  list-style: none;
  margin: 0;
  padding: 8px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.incident-master-item {
  display: flex;
  align-items: center;
  gap: 8px;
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
  border-color: var(--border-pill-sky);
  box-shadow: inset 2px 0 0 var(--color-primary);
}

.incident-item-trigger {
  flex: 1;
  min-width: 0;
  padding: 12px;
  border: 0;
  border-radius: var(--rounded-md);
  background: transparent;
  color: inherit;
  text-align: left;
  display: flex;
  flex-direction: column;
  gap: 8px;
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

.item-badge-group {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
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
  margin-right: 8px;
}

.incident-detail-pane {
  position: sticky;
  top: calc(var(--topbar-height) + 16px);
  padding: 20px;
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
  padding: 16px;
  border-radius: var(--rounded-lg);
  background-color: var(--surface-2);
  border: 1px solid var(--color-border-subtle);
  box-shadow: var(--shadow-card-specular);
  display: flex;
  flex-direction: column;
  gap: 8px;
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
  padding-bottom: 8px;
  border-bottom: 1px solid var(--color-border-row);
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

.fp-copy-wrap {
  display: inline-flex;
  align-items: center;
  justify-content: flex-end;
  flex-wrap: wrap;
  gap: 8px;
}

.load-more-row {
  display: flex;
  justify-content: center;
}

@media (max-width: 1023.98px) {
  .incidents-master-detail {
    grid-template-columns: minmax(0, 1fr);
  }

  .incidents-master-column {
    border-right: 0;
    background-color: var(--bg-card);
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
}
</style>
