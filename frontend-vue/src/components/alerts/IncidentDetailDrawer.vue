<script setup lang="ts">
import { formatIncidentDuration, type IncidentDto } from '@/api/alerts';
import { useAuthStore } from '@/stores/authStore';
import CopyButton from '@/components/common/CopyButton.vue';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import IncidentRcaPanel from '@/components/alerts/IncidentRcaPanel.vue';
import { capitalizeLabel, formatActorReference, formatUtcTimestamp } from '@/utils/format';

const auth = useAuthStore();

defineProps<{
  open: boolean;
  incident: IncidentDto | null;
  nodeName?: string;
  isOperatorOrHigher: boolean;
  busy: boolean;
}>();

const emit = defineEmits<{
  close: [];
  ack: [incident: IncidentDto];
  resolve: [incident: IncidentDto];
}>();

function ackActor(actorId: string | null) {
  return formatActorReference(actorId, auth.user);
}
</script>

<template>
  <SlideOverDrawer
    :open="open"
    :title="incident ? incident.title : 'Incident Details'"
    :subtitle="incident ? `${capitalizeLabel(incident.severity)} · ${incident.id.slice(0, 8)}` : undefined"
    @close="emit('close')"
  >
    <div v-if="incident" class="detail-stack">
      <div class="badge-row">
        <StatusDot :status="incident.status" />
        <span
          class="badge"
          :class="incident.severity === 'critical' ? 'badge-rose' : incident.severity === 'warning' ? 'badge-amber' : 'badge-neutral'"
        >
          {{ capitalizeLabel(incident.severity) }}
        </span>
        <span v-if="incident.auto_resolved" class="badge badge-emerald font-mono">Auto-Resolved</span>
        <span v-if="incident.duration_secs !== null && incident.duration_secs !== undefined" class="badge badge-neutral font-mono">
          {{ formatIncidentDuration(incident.duration_secs) }}
        </span>
      </div>

      <div class="card summary-box">
        <h3 class="section-cap font-mono">SUMMARY</h3>
        <p class="summary-text">{{ incident.summary }}</p>
      </div>

      <dl class="kv-grid">
        <div class="kv-row">
          <dt>Incident ID</dt>
          <dd class="font-mono">{{ incident.id }}</dd>
        </div>
        <div class="kv-row">
          <dt>Target Node</dt>
          <dd class="font-mono">{{ nodeName ?? incident.node_id ?? 'workspace' }}</dd>
        </div>
        <div class="kv-row">
          <dt>Rule ID</dt>
          <dd class="font-mono">{{ incident.rule_id ?? '--' }}</dd>
        </div>
        <div class="kv-row">
          <dt>Fingerprint</dt>
          <dd class="font-mono fp-copy-wrap">
            <span>{{ incident.fingerprint }}</span>
            <CopyButton :value="incident.fingerprint" size="xs" aria-label="Copy incident fingerprint" />
          </dd>
        </div>
        <div class="kv-row">
          <dt>Fired At</dt>
          <dd class="font-mono">{{ formatUtcTimestamp(incident.opened_at) }}</dd>
        </div>
        <div class="kv-row">
          <dt>Acknowledged By</dt>
          <dd class="font-mono" :title="ackActor(incident.acknowledged_by).title">
            <span v-if="ackActor(incident.acknowledged_by).isShortBadge" class="badge badge-neutral font-mono">
              {{ ackActor(incident.acknowledged_by).text }}
            </span>
            <template v-else>{{ ackActor(incident.acknowledged_by).text }}</template>
          </dd>
        </div>
        <div class="kv-row">
          <dt>Resolved At</dt>
          <dd class="font-mono">{{ formatUtcTimestamp(incident.resolved_at) }}</dd>
        </div>
        <div v-if="incident.duration_secs !== null && incident.duration_secs !== undefined" class="kv-row">
          <dt>Duration</dt>
          <dd class="font-mono">{{ formatIncidentDuration(incident.duration_secs) }}</dd>
        </div>
        <div v-if="incident.resolved_value !== null && incident.resolved_value !== undefined" class="kv-row">
          <dt>Resolved Value</dt>
          <dd class="font-mono">{{ incident.resolved_value }}</dd>
        </div>
      </dl>

      <IncidentRcaPanel
        :incident="incident"
        :is-operator-or-higher="isOperatorOrHigher"
      />
    </div>

    <template v-if="incident" #footer>
      <router-link
        :to="incident.node_id ? { path: '/logs', query: { node: incident.node_id } } : { path: '/logs' }"
        class="btn btn-secondary"
      >
        View Target Logs
      </router-link>
      <button
        type="button"
        class="btn btn-secondary"
        data-testid="drawer-incident-ack-btn"
        :disabled="!isOperatorOrHigher || incident.status !== 'open' || busy"
        @click="emit('ack', incident)"
      >
        Acknowledge
      </button>
      <button
        type="button"
        class="btn btn-primary"
        data-testid="drawer-incident-resolve-btn"
        :disabled="!isOperatorOrHigher || incident.status === 'resolved' || busy"
        @click="emit('resolve', incident)"
      >
        Resolve
      </button>
    </template>
  </SlideOverDrawer>
</template>

<style scoped>
.detail-stack { display: flex; flex-direction: column; gap: 16px; min-width: 0; }
.badge-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.summary-box {
  padding: 16px;
  display: flex;
  flex-direction: column;
  gap: 8px;
  background-color: var(--surface-2);
  border-radius: var(--rounded-lg);
  box-shadow: var(--shadow-card-specular);
}
.section-cap { font-size: 11px; color: var(--text-muted); font-weight: 600; letter-spacing: 0.05em; }
.summary-text { font-size: var(--text-body-sm); color: var(--text-primary); line-height: 1.5; overflow-wrap: anywhere; }
.kv-grid { margin: 0; display: flex; flex-direction: column; gap: 8px; }
.kv-row { display: flex; justify-content: space-between; gap: 12px; padding-bottom: 8px; border-bottom: 1px solid var(--color-border-row); font-size: var(--text-caption); }
.kv-row:last-child { border-bottom: 0; padding-bottom: 0; }
.kv-row dt { color: var(--text-muted); }
.kv-row dd { margin: 0; color: var(--text-primary); text-align: right; word-break: break-all; }
.fp-copy-wrap { display: inline-flex; align-items: center; justify-content: flex-end; flex-wrap: wrap; gap: 8px; }
</style>
