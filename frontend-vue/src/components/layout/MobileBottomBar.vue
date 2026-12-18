<script setup lang="ts">
import { computed } from 'vue';
import { useRoute } from 'vue-router';
import { ROUTE_CAPABILITY_MAP, type Capability } from '@/api/iam';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';

interface PinnedTab {
  to: string;
  label: string;
  icon: string;
  requiredAnyCapabilities: readonly Capability[];
}

const PINNED_TABS: readonly PinnedTab[] = [
  { to: '/', label: 'Overview', icon: 'overview', requiredAnyCapabilities: ROUTE_CAPABILITY_MAP['/'] },
  { to: '/hosts', label: 'Hosts', icon: 'hosts', requiredAnyCapabilities: ROUTE_CAPABILITY_MAP['/hosts'] },
  { to: '/workloads', label: 'Workloads', icon: 'workloads', requiredAnyCapabilities: ROUTE_CAPABILITY_MAP['/workloads'] },
  { to: '/alerts', label: 'Alerts', icon: 'alerts', requiredAnyCapabilities: ROUTE_CAPABILITY_MAP['/alerts'] },
];

const route = useRoute();
const app = useAppStore();
const auth = useAuthStore();

const visiblePinnedTabs = computed(() =>
  PINNED_TABS.filter((tab) => auth.canAny(tab.requiredAnyCapabilities)),
);

function isActive(path: string): boolean {
  if (path === '/') return route.path === '/';
  return route.path === path || route.path.startsWith(`${path}/`);
}

const isMoreActive = computed(
  () => route.path !== '/login' && !PINNED_TABS.some((t) => isActive(t.to)),
);
</script>

<template>
  <nav class="mobile-bottom-bar" aria-label="Mobile Primary Navigation">
    <router-link
      v-for="tab in visiblePinnedTabs"
      :key="tab.to"
      :to="tab.to"
      class="mobile-bottom-link"
      :class="{ 'is-active': isActive(tab.to) }"
    >
      <span
        class="inline-flex h-6 w-9 items-center justify-center rounded-md transition-colors"
        :class="isActive(tab.to) ? 'bg-[var(--bg-pill-sky)] text-[var(--fg-pill-sky)]' : ''"
      >
        <BaseIcon :name="tab.icon" :size="17" />
      </span>
      <span>{{ tab.label }}</span>
    </router-link>

    <button
      type="button"
      class="mobile-bottom-link"
      :class="{ 'is-active': isMoreActive }"
      aria-label="More navigation"
      @click="app.openMobileSidebar()"
    >
      <span
        class="inline-flex h-6 w-9 items-center justify-center rounded-md transition-colors"
        :class="isMoreActive ? 'bg-[var(--bg-pill-sky)] text-[var(--fg-pill-sky)]' : ''"
      >
        <BaseIcon name="more-horizontal" :size="17" />
      </span>
      <span>More</span>
    </button>
  </nav>
</template>
