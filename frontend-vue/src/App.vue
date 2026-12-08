<script setup lang="ts">
import { computed } from 'vue';
import { useRoute } from 'vue-router';
import AppShell from '@/components/layout/AppShell.vue';

const route = useRoute();
const isPublicLayout = computed(() => Boolean(route.meta.public));
</script>

<template>
  <UApp :toaster="{ position: 'bottom-right' }">
    <router-view v-if="isPublicLayout" />
    <AppShell v-else>
      <router-view />
    </AppShell>
  </UApp>
</template>
