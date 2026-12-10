<script setup lang="ts">
import { computed } from 'vue';
import { useRoute } from 'vue-router';
import { useAppStore } from '@/stores/appStore';
import type { RouteMetaInfo } from '@/router';
import BaseIcon from '@/components/common/BaseIcon.vue';
import GlobalContextSelector from './GlobalContextSelector.vue';
import NotificationCenterPopover from './NotificationCenterPopover.vue';

const route = useRoute();
const app = useAppStore();

const meta = computed(() => route.meta as Partial<RouteMetaInfo>);
const showContextSelector = computed(
  () => Boolean(meta.value.showContextSelector) && app.availableClusters.length > 0,
);
</script>

<template>
  <header class="top-hud">
    <div class="hud-left">
      <button
        type="button"
        class="btn btn-ghost btn-sm mobile-menu-btn"
        aria-label="Open navigation menu"
        @click="app.openMobileSidebar()"
      >
        <BaseIcon name="menu" :size="18" />
      </button>

      <nav class="hud-breadcrumb" aria-label="Breadcrumb">
        <span v-if="meta.section" class="hud-breadcrumb-section">{{ meta.section }}</span>
        <span v-if="meta.section" class="hud-breadcrumb-sep" aria-hidden="true">/</span>
        <span class="hud-breadcrumb-current">{{ meta.title ?? 'Console' }}</span>
      </nav>
    </div>

    <button
      type="button"
      class="hud-search-trigger"
      aria-label="Open command palette"
      @click="app.openCommandPalette()"
    >
      <span class="inline-flex items-center gap-2">
        <BaseIcon name="search" :size="14" class="text-[var(--text-muted)]" />
        <span class="hud-search-label">Jump to screen or command...</span>
      </span>
      <kbd class="hud-search-kbd">⌘K</kbd>
    </button>

    <div class="hud-right">
      <GlobalContextSelector v-if="showContextSelector" />

      <NotificationCenterPopover />

      <button
        type="button"
        class="btn btn-ghost btn-sm h-8 w-8 rounded-lg p-0 max-md:h-11 max-md:min-h-11 max-md:w-11 max-md:min-w-11"
        :aria-label="app.theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'"
        @click="app.toggleTheme()"
      >
        <BaseIcon :name="app.theme === 'dark' ? 'sun' : 'moon'" :size="16" />
      </button>
    </div>
  </header>
</template>
