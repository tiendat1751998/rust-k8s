<script setup lang="ts">
import { computed } from 'vue';
import { useRoute } from 'vue-router';
import { useAppStore } from '@/stores/appStore';
import type { RouteMetaInfo } from '@/router';
import BaseIcon from '@/components/common/BaseIcon.vue';
import GlobalContextSelector from './GlobalContextSelector.vue';

const route = useRoute();
const app = useAppStore();

const meta = computed(() => route.meta as Partial<RouteMetaInfo>);
const showContextSelector = computed(() => Boolean(meta.value.showContextSelector));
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
      <span class="hud-search-left">
        <BaseIcon name="search" :size="14" />
        <span class="hud-search-label">Jump to screen or command...</span>
      </span>
      <kbd class="hud-search-kbd">Ctrl+K</kbd>
    </button>

    <div class="hud-right">
      <GlobalContextSelector v-if="showContextSelector" />

      <router-link
        to="/alerts"
        class="btn btn-ghost btn-sm alert-bell-btn"
        aria-label="Open alerts and incidents"
      >
        <BaseIcon name="alerts" :size="16" />
        <span v-if="app.alertCount > 0" class="badge badge-rose font-mono">
          {{ app.alertCount }}
        </span>
      </router-link>

      <button
        type="button"
        class="btn btn-ghost btn-sm"
        :aria-label="app.theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'"
        @click="app.toggleTheme()"
      >
        <BaseIcon :name="app.theme === 'dark' ? 'sun' : 'moon'" :size="16" />
      </button>
    </div>
  </header>
</template>

<style scoped>
.hud-search-left {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}

.alert-bell-btn {
  gap: 5px;
}
</style>
