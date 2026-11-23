<script setup lang="ts">
export interface SummaryStripItem {
  key: string;
  label: string;
  value: string | number;
  tone?: 'success' | 'warning' | 'danger' | 'neutral';
  pill?: boolean;
  to?: string;
}

defineProps<{
  items: SummaryStripItem[];
}>();
</script>

<template>
  <section class="summary-strip" aria-label="Operational Summary">
    <template v-for="(item, idx) in items" :key="item.key">
      <span v-if="idx > 0" class="summary-divider" aria-hidden="true" />
      <component :is="item.to ? 'router-link' : 'div'" :to="item.to" class="summary-item">
        <span
          class="status-dot-6px"
          :class="{
            'dot-success': item.tone === 'success',
            'dot-warning': item.tone === 'warning',
            'dot-danger': item.tone === 'danger',
            'dot-neutral': !item.tone || item.tone === 'neutral',
          }"
          aria-hidden="true"
        />
        <span>{{ item.label }}:</span>
        <span
          v-if="item.pill"
          class="badge"
          :class="{
            'badge-rose': item.tone === 'danger',
            'badge-amber': item.tone === 'warning',
            'badge-neutral': !item.tone || item.tone === 'neutral' || item.tone === 'success',
          }"
        >
          {{ item.value }}
        </span>
        <span v-else class="summary-value">{{ item.value }}</span>
      </component>
    </template>
  </section>
</template>
