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

function hasSemanticTone(tone: SummaryStripItem['tone']): boolean {
  return tone === 'success' || tone === 'warning' || tone === 'danger';
}

function dotClass(tone: SummaryStripItem['tone']): string {
  if (tone === 'success') return 'dot-success';
  if (tone === 'warning') return 'dot-warning';
  if (tone === 'danger') return 'dot-danger';
  return '';
}

function badgeClass(tone: SummaryStripItem['tone']): string {
  if (tone === 'danger') return 'badge-rose';
  if (tone === 'warning') return 'badge-amber';
  return 'badge-neutral';
}
</script>

<template>
  <section class="summary-strip" aria-label="Operational Summary">
    <component
      :is="item.to ? 'router-link' : 'div'"
      v-for="item in items"
      :key="item.key"
      :to="item.to"
      class="summary-item"
      :class="{ 'is-link': Boolean(item.to) }"
    >
      <span class="summary-label">
        <span
          v-if="hasSemanticTone(item.tone)"
          class="status-dot-6px"
          :class="dotClass(item.tone)"
          aria-hidden="true"
        />
        <span class="truncate">{{ item.label }}</span>
      </span>
      <div class="summary-value-row">
        <span
          v-if="item.pill"
          class="badge"
          :class="badgeClass(item.tone)"
        >
          {{ item.value }}
        </span>
        <span v-else class="summary-value">{{ item.value }}</span>
      </div>
    </component>
  </section>
</template>
