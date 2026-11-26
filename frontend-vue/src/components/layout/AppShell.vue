<script setup lang="ts">
import { computed, onMounted, onUnmounted } from 'vue';
import { useRoute } from 'vue-router';
import { apiClient } from '@/api/client';
import { useAppStore } from '@/stores/appStore';
import type { RouteMetaInfo } from '@/router';
import AppSidebar from './AppSidebar.vue';
import TopHud from './TopHud.vue';
import MobileBottomBar from './MobileBottomBar.vue';
import CommandPaletteModal from './CommandPaletteModal.vue';
import StepUpTotpModal from '@/components/common/StepUpTotpModal.vue';

const route = useRoute();
const app = useAppStore();

const contentClass = computed(() => {
  const meta = route.meta as Partial<RouteMetaInfo>;
  return meta.routeClass ? [meta.routeClass] : [];
});

function onGlobalShortcut(event: KeyboardEvent): void {
  if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
    event.preventDefault();
    if (app.commandPaletteOpen) {
      app.closeCommandPalette();
    } else {
      app.openCommandPalette();
    }
  }
}

async function handleStepUpConfirm(code: string, action?: string, targetId?: string): Promise<void> {
  await app.submitStepUpCode(code, (totpCode, act, tid) =>
    apiClient.stepUp(totpCode, action ?? act, targetId ?? tid),
  );
}

onMounted(() => {
  window.addEventListener('keydown', onGlobalShortcut);
});

onUnmounted(() => {
  window.removeEventListener('keydown', onGlobalShortcut);
});
</script>

<template>
  <div class="app-shell">
    <AppSidebar />

    <div class="app-main-column">
      <TopHud />

      <main class="app-content" :class="contentClass">
        <slot>
          <router-view />
        </slot>
      </main>
    </div>

    <MobileBottomBar />

    <CommandPaletteModal
      :open="app.commandPaletteOpen"
      @close="app.closeCommandPalette()"
    />

    <StepUpTotpModal
      :open="Boolean(app.stepUpPrompt)"
      :action-summary="app.stepUpPrompt?.actionSummary ?? ''"
      :resource-id="app.stepUpPrompt?.resourceId"
      :action="app.stepUpPrompt?.action"
      :target-id="app.stepUpPrompt?.targetId"
      :submitting="Boolean(app.stepUpPrompt?.submitting)"
      :error="app.stepUpPrompt?.error ?? null"
      @confirm="handleStepUpConfirm"
      @cancel="app.cancelStepUp()"
    />
  </div>
</template>
