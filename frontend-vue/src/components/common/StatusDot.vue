<script setup lang="ts">
import { computed } from 'vue';

export type StatusVariant = 'auto' | 'online' | 'warning' | 'offline' | 'neutral';

const props = withDefaults(
  defineProps<{
    status: string;
    label?: string;
    variant?: StatusVariant;
    dotOnly?: boolean;
  }>(),
  {
    label: undefined,
    variant: 'auto',
    dotOnly: false,
  },
);

const HEALTHY_STATUSES = new Set([
  'online',
  'healthy',
  'ready',
  'succeeded',
  'available',
  'connected',
  'verified',
  'enabled',
  'resolved',
  'running',
  'enrolled',
]);

const WARNING_STATUSES = new Set([
  'degraded',
  'warning',
  'progressing',
  'burning',
  'queued',
  'acknowledged',
  'pending',
  'polling',
]);

const OFFLINE_STATUSES = new Set([
  'offline',
  'failed',
  'critical',
  'unreachable',
  'exhausted',
  'open',
  'error',
]);

const resolvedTone = computed<'online' | 'warning' | 'offline' | 'neutral'>(() => {
  if (props.variant !== 'auto') {
    return props.variant;
  }
  const normalized = props.status.trim().toLowerCase();
  if (HEALTHY_STATUSES.has(normalized)) return 'online';
  if (WARNING_STATUSES.has(normalized)) return 'warning';
  if (OFFLINE_STATUSES.has(normalized)) return 'offline';
  return 'neutral';
});

const displayLabel = computed(() => {
  if (props.label !== undefined) return props.label;
  if (!props.status) return '--';
  return props.status.charAt(0).toUpperCase() + props.status.slice(1);
});
</script>

<template>
  <span v-if="resolvedTone === 'online' || dotOnly" class="status-inline">
    <span
      class="status-dot-6px"
      :class="{
        'dot-success': resolvedTone === 'online',
        'dot-warning': resolvedTone === 'warning',
        'dot-danger': resolvedTone === 'offline',
        'dot-neutral': resolvedTone === 'neutral',
      }"
      aria-hidden="true"
    />
    <span v-if="!dotOnly">{{ displayLabel }}</span>
  </span>

  <span
    v-else
    class="badge"
    :class="{
      'badge-amber': resolvedTone === 'warning',
      'badge-rose': resolvedTone === 'offline',
      'badge-neutral': resolvedTone === 'neutral',
    }"
  >
    <span
      class="status-dot-6px"
      :class="{
        'dot-warning': resolvedTone === 'warning',
        'dot-danger': resolvedTone === 'offline',
        'dot-neutral': resolvedTone === 'neutral',
      }"
      aria-hidden="true"
    />
    <span>{{ displayLabel }}</span>
  </span>
</template>
