<script setup lang="ts">
import type { AuditEventDto } from '@/api/settings';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import { formatActorReference, formatUtcTimestamp } from '@/utils/format';

defineProps<{
  open: boolean;
  event: AuditEventDto | null;
}>();

const emit = defineEmits<{
  close: [];
}>();
</script>

<template>
  <SlideOverDrawer
    :open="open"
    :title="event ? event.action : 'Audit Event Metadata'"
    :subtitle="event ? `${event.target_type}:${event.target_id}` : undefined"
    @close="emit('close')"
  >
    <div v-if="event" class="audit-stack">
      <div class="badge-row">
        <span class="badge font-mono" :class="event.step_up ? 'badge-amber' : 'badge-neutral'">
          {{ event.step_up ? 'Step-Up Verified' : 'Standard Auth' }}
        </span>
        <span class="badge badge-neutral font-mono">Immutable Ledger</span>
      </div>

      <dl class="kv-grid">
        <div class="kv-row">
          <dt>Event ID</dt>
          <dd class="font-mono">{{ event.id }}</dd>
        </div>
        <div class="kv-row">
          <dt>Occurred At (UTC)</dt>
          <dd class="font-mono">{{ formatUtcTimestamp(event.occurred_at) }}</dd>
        </div>
        <div class="kv-row">
          <dt>Actor</dt>
          <dd class="font-mono" :title="event.actor_email ?? event.actor_user_id ?? undefined">
            {{ event.actor_email ?? (event.actor_user_id ? formatActorReference(event.actor_user_id).text : 'System') }}
          </dd>
        </div>
        <div class="kv-row">
          <dt>Request ID</dt>
          <dd class="font-mono">{{ event.request_id ?? '--' }}</dd>
        </div>
        <div class="kv-row">
          <dt>Client IP</dt>
          <dd class="font-mono">{{ event.ip_addr ?? '--' }}</dd>
        </div>
      </dl>

      <div class="meta-block">
        <h3 class="meta-label font-mono">SANITIZED METADATA JSONB</h3>
        <pre class="meta-pre font-mono">{{ JSON.stringify(event.metadata ?? {}, null, 2) }}</pre>
      </div>
    </div>
  </SlideOverDrawer>
</template>

<style scoped>
.audit-stack { display: flex; flex-direction: column; gap: 14px; }
.badge-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.kv-grid { margin: 0; display: flex; flex-direction: column; gap: 8px; }
.kv-row { display: flex; justify-content: space-between; gap: 12px; padding-bottom: 6px; border-bottom: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.kv-row dt { color: var(--text-muted); }
.kv-row dd { margin: 0; color: var(--text-primary); text-align: right; word-break: break-all; }
.meta-block { display: flex; flex-direction: column; gap: 6px; }
.meta-label { font-size: 11px; font-weight: 600; color: var(--text-muted); }
.meta-pre { margin: 0; padding: 10px; border-radius: var(--rounded-md); background-color: var(--bg-terminal); border: 1px solid var(--color-border-subtle); font-size: 11.5px; overflow-x: auto; white-space: pre-wrap; word-break: break-word; }
</style>
