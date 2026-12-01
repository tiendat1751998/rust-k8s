<script setup lang="ts">
import type { IncidentDto } from '@/api/alerts';
import { useAuthStore } from '@/stores/authStore';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import StatusDot from '@/components/common/StatusDot.vue';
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
          <dd class="font-mono">{{ incident.fingerprint }}</dd>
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
      </dl>
    </div>

    <template v-if="incident" #footer>
      <router-link
        :to="incident.node_id ? { path: '/logs', query: { node: incident.node_id } } : { path: '/logs' }"
        class="btn btn-secondary btn-sm"
      >
        View Target Logs
      </router-link>
      <button
        type="button"
        class="btn btn-secondary btn-sm"
        data-testid="drawer-incident-ack-btn"
        :disabled="!isOperatorOrHigher || incident.status !== 'open' || busy"
        @click="emit('ack', incident)"
      >
        Acknowledge
      </button>
      <button
        type="button"
        class="btn btn-primary btn-sm"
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
.detail-stack { display: flex; flex-direction: column; gap: 14px; }
.badge-row { display: flex; align-items: center; gap: 8px; }
.summary-box { padding: 12px; display: flex; flex-direction: column; gap: 6px; }
.section-cap { font-size: 11px; color: var(--text-muted); font-weight: 600; }
.summary-text { font-size: var(--text-body-sm); color: var(--text-primary); }
.kv-grid { margin: 0; display: flex; flex-direction: column; gap: 8px; }
.kv-row { display: flex; justify-content: space-between; gap: 12px; padding-bottom: 6px; border-bottom: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.kv-row dt { color: var(--text-muted); }
.kv-row dd { margin: 0; color: var(--text-primary); text-align: right; word-break: break-all; }
</style>
