<script setup lang="ts">
import type { ExecutionHistoryEntry } from '@/api/automation';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import { formatUtcTimestamp, playbookCommandLabel, triggerKindLabel } from '@/utils/format';

defineProps<{
  open: boolean;
  entry: ExecutionHistoryEntry | null;
}>();

const emit = defineEmits<{
  close: [];
}>();
</script>

<template>
  <SlideOverDrawer
    :open="open"
    :title="entry ? entry.playbookName : 'Execution Output'"
    :subtitle="entry ? `${playbookCommandLabel(entry.commandKind)} · ${entry.id.slice(0, 8)}` : undefined"
    @close="emit('close')"
  >
    <div v-if="entry" class="exec-stack">
      <div class="badge-row">
        <StatusDot :status="entry.status" />
        <span class="badge badge-neutral">{{ triggerKindLabel(entry.triggerSource) }}</span>
        <span v-if="entry.durationMs !== null" class="badge badge-neutral font-mono">{{ entry.durationMs }} ms</span>
      </div>

      <dl class="kv-grid kv-card">
        <div class="kv-row">
          <dt>Target Node</dt>
          <dd class="font-mono">{{ entry.nodeLabel }}</dd>
        </div>
        <div class="kv-row">
          <dt>Occurred At</dt>
          <dd class="font-mono">{{ formatUtcTimestamp(entry.occurredAt) }}</dd>
        </div>
      </dl>

      <div v-if="entry.error" class="alert-banner" role="alert">
        <span>{{ entry.error }}</span>
      </div>

      <div class="meta-block">
        <h3 class="meta-label font-mono">COMPILED AGENT COMMAND</h3>
        <pre class="meta-pre font-mono">{{ JSON.stringify(entry.compiledCommand ?? {}, null, 2) }}</pre>
      </div>

      <div class="meta-block">
        <h3 class="meta-label font-mono">SCRUBBED AGENT OUTPUT</h3>
        <pre class="meta-pre font-mono">{{ entry.output ?? (entry.detail ? JSON.stringify(entry.detail, null, 2) : '--') }}</pre>
      </div>
    </div>
  </SlideOverDrawer>
</template>

<style scoped>
.exec-stack { display: flex; flex-direction: column; gap: 16px; min-width: 0; }
.badge-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.kv-card {
  padding: 12px 16px;
  border-radius: var(--rounded-lg);
  background-color: var(--surface-2);
  border: 1px solid var(--color-border-subtle);
  box-shadow: var(--shadow-card-specular);
}
.kv-grid { margin: 0; display: flex; flex-direction: column; gap: 8px; }
.kv-row { display: flex; justify-content: space-between; gap: 12px; padding-bottom: 8px; border-bottom: 1px solid var(--color-border-row); font-size: var(--text-caption); }
.kv-row:last-child { border-bottom: 0; padding-bottom: 0; }
.kv-row dt { color: var(--text-muted); }
.kv-row dd { margin: 0; color: var(--text-primary); text-align: right; }
.meta-block { display: flex; flex-direction: column; gap: 8px; }
.meta-label { font-size: 11px; font-weight: 600; letter-spacing: 0.05em; color: var(--text-muted); }
.meta-pre { margin: 0; padding: 12px; border-radius: var(--rounded-lg); background-color: var(--bg-terminal); border: 1px solid var(--color-border-subtle); box-shadow: var(--shadow-xs); font-size: 12px; overflow-x: auto; white-space: pre-wrap; word-break: break-word; }
</style>
