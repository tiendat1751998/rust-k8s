<script setup lang="ts">
import { nextTick, onUnmounted, ref, useId, watch } from 'vue';
import BaseIcon from './BaseIcon.vue';

const props = withDefaults(
  defineProps<{
    open: boolean;
    title: string;
    subtitle?: string;
    width?: string;
  }>(),
  {
    subtitle: undefined,
    width: 'min(540px, 100vw)',
  },
);

const emit = defineEmits<{
  close: [];
  'update:open': [value: boolean];
}>();

const closeBtnRef = ref<HTMLButtonElement | null>(null);
const titleId = `drawer-title-${useId()}`;
let previousFocused: HTMLElement | null = null;

function closeDrawer(): void {
  emit('close');
  emit('update:open', false);
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open) {
    if (document.body.querySelector('.modal-backdrop')) {
      return;
    }
    event.preventDefault();
    closeDrawer();
  }
}

watch(
  () => props.open,
  async (isOpen) => {
    if (isOpen) {
      previousFocused =
        document.activeElement instanceof HTMLElement ? document.activeElement : null;
      window.addEventListener('keydown', onKeydown);
      await nextTick();
      closeBtnRef.value?.focus();
    } else {
      window.removeEventListener('keydown', onKeydown);
      previousFocused?.focus();
      previousFocused = null;
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown);
});
</script>

<template>
  <Teleport to="body">
    <div v-if="open" class="drawer-backdrop" @click.self="closeDrawer">
      <aside
        class="drawer-panel"
        :style="{ width }"
        role="dialog"
        aria-modal="true"
        :aria-labelledby="titleId"
      >
        <header class="drawer-header">
          <div class="drawer-heading">
            <h2 :id="titleId" class="drawer-title">{{ title }}</h2>
            <p v-if="subtitle" class="drawer-subtitle">{{ subtitle }}</p>
          </div>
          <div class="drawer-head-actions">
            <slot name="header-extra" />
            <button
              ref="closeBtnRef"
              type="button"
              class="btn btn-ghost btn-sm"
              aria-label="Close drawer"
              @click="closeDrawer"
            >
              <BaseIcon name="x" :size="16" />
            </button>
          </div>
        </header>

        <div class="drawer-body">
          <slot />
        </div>

        <footer v-if="$slots.footer" class="drawer-footer">
          <slot name="footer" />
        </footer>
      </aside>
    </div>
  </Teleport>
</template>

<style scoped>
.drawer-header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  padding: 16px 20px;
  border-bottom: 1px solid var(--color-border-subtle);
}

.drawer-heading {
  min-width: 0;
}

.drawer-title {
  font-size: var(--text-title-sm);
  font-weight: 600;
  color: var(--text-primary);
}

.drawer-subtitle {
  margin-top: 2px;
  font-size: var(--text-caption);
  color: var(--text-muted);
}

.drawer-head-actions {
  display: flex;
  align-items: center;
  gap: 6px;
}

.drawer-body {
  flex: 1;
  overflow-y: auto;
  padding: 16px 20px;
}

.drawer-footer {
  padding: 12px 20px;
  border-top: 1px solid var(--color-border-subtle);
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 8px;
}
</style>
