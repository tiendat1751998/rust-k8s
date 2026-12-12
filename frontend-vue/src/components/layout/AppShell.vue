<script setup lang="ts">
import { computed, onMounted, onUnmounted, watch } from 'vue';
import { RouterView, useRoute } from 'vue-router';
import { apiClient } from '@/api/client';
import { isSoloDirectConfirmationToken } from '@/api/governance';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import { useTerminalStore } from '@/stores/terminalStore';
import type { RouteMetaInfo } from '@/router';
import AppSidebar from './AppSidebar.vue';
import TopHud from './TopHud.vue';
import MobileBottomBar from './MobileBottomBar.vue';
import CommandPaletteModal from './CommandPaletteModal.vue';
import TerminalBottomDock from './TerminalBottomDock.vue';
import ApprovalsInboxDrawer from './ApprovalsInboxDrawer.vue';
import StepUpTotpModal from '@/components/common/StepUpTotpModal.vue';

const route = useRoute();
const app = useAppStore();
const auth = useAuthStore();
const terminalStore = useTerminalStore();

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
  if (isSoloDirectConfirmationToken(code)) {
    app.confirmSoloDirect();
    return;
  }
  await app.submitStepUpCode(code, (totpCode, act, tid) =>
    apiClient.stepUp(totpCode, action ?? act, targetId ?? tid),
  );
}

onMounted(() => {
  window.addEventListener('keydown', onGlobalShortcut);
});

watch(
  [() => auth.isAuthenticated, () => auth.workspaceId],
  ([isAuth, wsId], [prevAuth, prevWs]) => {
    if (!isAuth || (prevAuth && prevWs && wsId !== prevWs)) {
      terminalStore.closeAll();
    }
  },
);

onUnmounted(() => {
  window.removeEventListener('keydown', onGlobalShortcut);
  terminalStore.closeAll();
});
</script>

<template>
  <div class="app-shell">
    <AppSidebar />

    <div class="app-main-column">
      <TopHud />

      <main class="app-content" :class="contentClass">
        <slot>
          <RouterView v-slot="{ Component, route: viewRoute }">
            <Transition name="route-fluid" mode="out-in">
              <component :is="Component" v-if="Component" :key="viewRoute.path" />
            </Transition>
          </RouterView>
        </slot>
      </main>

      <TerminalBottomDock />
    </div>

    <MobileBottomBar />

    <CommandPaletteModal
      :open="app.commandPaletteOpen"
      @close="app.closeCommandPalette()"
    />

    <ApprovalsInboxDrawer
      :open="app.approvalsInboxOpen"
      @close="app.closeApprovalsInbox()"
    />

    <StepUpTotpModal
      :open="Boolean(app.stepUpPrompt)"
      :action-summary="app.stepUpPrompt?.actionSummary ?? ''"
      :resource-id="app.stepUpPrompt?.resourceId"
      :action="app.stepUpPrompt?.action"
      :target-id="app.stepUpPrompt?.targetId"
      :allow-solo-transition="Boolean(app.stepUpPrompt?.allowSoloTransition)"
      :force-totp="Boolean(app.stepUpPrompt?.forceTotp)"
      :submitting="Boolean(app.stepUpPrompt?.submitting)"
      :error="app.stepUpPrompt?.error ?? null"
      @confirm="handleStepUpConfirm"
      @cancel="app.cancelStepUp()"
    />
  </div>
</template>
