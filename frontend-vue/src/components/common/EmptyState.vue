<script setup lang="ts">
import BaseIcon, { type IconName } from './BaseIcon.vue';

withDefaults(
  defineProps<{
    title?: string;
    description?: string;
    icon?: IconName | string;
    compact?: boolean;
  }>(),
  {
    title: 'No items found',
    description: 'Nothing matches the current filter criteria.',
    icon: 'inbox',
    compact: false,
  },
);
</script>

<template>
  <section class="empty-panel" :class="{ 'is-compact': compact }">
    <div class="empty-icon-badge" aria-hidden="true">
      <slot name="icon">
        <BaseIcon :name="icon" :size="20" />
      </slot>
    </div>
    <p class="empty-title">{{ title }}</p>
    <p v-if="description" class="empty-desc">{{ description }}</p>
    <div v-if="$slots.actions" class="empty-actions">
      <slot name="actions" />
    </div>
  </section>
</template>

<style scoped>
.empty-panel {
  padding: 36px 24px;
  text-align: center;
  background-color: var(--surface-1);
  background-image: var(--bg-dot-grid);
  background-size: 20px 20px;
  border: 1px solid var(--color-border-subtle);
  border-radius: var(--rounded-xl);
  box-shadow: var(--shadow-card-specular);
  display: flex;
  flex-direction: column;
  align-items: center;
}

.empty-panel.is-compact {
  padding: 24px 16px;
}

.empty-icon-badge {
  width: 44px;
  height: 44px;
  margin-bottom: 12px;
  border-radius: var(--rounded-lg);
  background-color: var(--bg-card);
  border: 1px solid var(--color-border-strong);
  box-shadow: var(--shadow-card-specular), 0 0 0 4px var(--bg-tonal-subtle);
  color: var(--text-secondary);
  display: inline-flex;
  align-items: center;
  justify-content: center;
}

.empty-title {
  font-size: 14px;
  font-weight: 600;
  letter-spacing: -0.01em;
  color: var(--text-primary);
}

.empty-desc {
  margin-top: 4px;
  max-width: 46ch;
  font-size: 12px;
  line-height: 1.5;
  color: var(--text-muted);
}

.empty-actions {
  margin-top: 16px;
  display: flex;
  flex-wrap: wrap;
  justify-content: center;
  gap: 8px;
}
</style>
