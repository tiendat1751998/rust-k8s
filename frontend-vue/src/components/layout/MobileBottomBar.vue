<script setup lang="ts">
import { useRoute } from 'vue-router';
import BaseIcon from '@/components/common/BaseIcon.vue';

const PINNED_TABS = [
  { to: '/', label: 'Overview', icon: 'overview' },
  { to: '/hosts', label: 'Hosts', icon: 'hosts' },
  { to: '/workloads', label: 'Workloads', icon: 'workloads' },
  { to: '/logs', label: 'Logs', icon: 'logs' },
  { to: '/alerts', label: 'Alerts', icon: 'alerts' },
];

const route = useRoute();

function isActive(path: string): boolean {
  if (path === '/') return route.path === '/';
  return route.path === path || route.path.startsWith(`${path}/`);
}
</script>

<template>
  <nav class="mobile-bottom-bar" aria-label="Mobile Primary Navigation">
    <router-link
      v-for="tab in PINNED_TABS"
      :key="tab.to"
      :to="tab.to"
      class="mobile-bottom-link"
      :class="{ 'is-active': isActive(tab.to) }"
    >
      <BaseIcon :name="tab.icon" :size="18" />
      <span>{{ tab.label }}</span>
    </router-link>
  </nav>
</template>
