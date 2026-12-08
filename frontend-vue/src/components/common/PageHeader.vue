<script setup lang="ts">
defineProps<{
  title: string;
  description?: string;
}>();
</script>

<template>
  <header class="view-header">
    <div class="min-w-0">
      <h1 class="view-title">{{ title }}</h1>
      <p v-if="$slots.subtitle || description" class="view-desc">
        <slot name="subtitle">{{ description }}</slot>
      </p>
    </div>
    <div v-if="$slots.actions" class="view-actions">
      <slot name="actions" />
    </div>
  </header>
</template>
