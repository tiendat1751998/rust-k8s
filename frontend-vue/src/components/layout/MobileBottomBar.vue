<script setup lang="ts">
import { computed } from 'vue';
import { useRoute } from 'vue-router';
import { useAppStore } from '@/stores/appStore';
import BaseIcon from '@/components/common/BaseIcon.vue';

const PINNED_TABS = [
  { to: '/', label: 'Overview', icon: 'overview' },
  { to: '/hosts', label: 'Hosts', icon: 'hosts' },
  { to: '/workloads', label: 'Workloads', icon: 'workloads' },
  { to: '/alerts', label: 'Alerts', icon: 'alerts' },
];

const MORE_ROUTES = ['/logs', '/backups', '/automation', '/settings'];

const route = useRoute();
const app = useAppStore();

const isMoreActive = computed(() =>
  MORE_ROUTES.some((p) => route.path === p || route.path.startsWith(`${p}/`)),
);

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

    <button
      type="button"
      class="mobile-bottom-link"
      :class="{ 'is-active': isMoreActive }"
      aria-label="More navigation"
      @click="app.openMobileSidebar()"
    >
      <BaseIcon name="more-horizontal" :size="18" />
      <span>More</span>
    </button>
  </nav>
</template>
