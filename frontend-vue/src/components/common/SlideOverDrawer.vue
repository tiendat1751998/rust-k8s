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
    <Transition name="drawer-spring">
      <div v-if="open" class="drawer-backdrop z-[40]" @click.self="closeDrawer">
        <aside
          class="drawer-panel bg-[var(--bg-elevated)]"
          :style="{ width }"
          role="dialog"
          aria-modal="true"
          :aria-labelledby="titleId"
        >
          <header
            class="flex items-start justify-between gap-4 border-b border-[var(--color-border-subtle)] bg-[var(--surface-2)] px-6 py-4"
          >
            <div class="min-w-0">
              <h2 :id="titleId" class="text-base font-semibold text-[var(--text-primary)]">
                {{ title }}
              </h2>
              <p v-if="subtitle" class="mt-1 text-xs text-[var(--text-muted)]">
                {{ subtitle }}
              </p>
            </div>
            <div class="flex shrink-0 items-center gap-2">
              <slot name="header-extra" />
              <button
                ref="closeBtnRef"
                type="button"
                class="btn btn-ghost btn-sm icon-btn w-8 h-8 max-md:h-11 max-md:w-11"
                aria-label="Close drawer"
                @click="closeDrawer"
              >
                <BaseIcon name="x" :size="16" />
              </button>
            </div>
          </header>

          <div class="min-h-0 flex-1 overflow-y-auto overscroll-contain px-6 py-4">
            <slot />
          </div>

          <footer
            v-if="$slots.footer"
            class="flex flex-wrap items-center justify-end gap-2 border-t border-[var(--color-border-subtle)] bg-[var(--surface-2)] px-6 py-3"
          >
            <slot name="footer" />
          </footer>
        </aside>
      </div>
    </Transition>
  </Teleport>
</template>
