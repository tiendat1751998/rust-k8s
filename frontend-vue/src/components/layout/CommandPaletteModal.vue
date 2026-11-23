<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, watch } from 'vue';
import { useRouter } from 'vue-router';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';

interface PaletteEntry {
  id: string;
  label: string;
  group: string;
  to?: string;
  action?: () => void;
}

const props = defineProps<{
  open: boolean;
}>();

const emit = defineEmits<{
  close: [];
}>();

const router = useRouter();
const app = useAppStore();
const auth = useAuthStore();

const query = ref('');
const selectedIndex = ref(0);
const inputRef = ref<HTMLInputElement | null>(null);
let previousFocused: HTMLElement | null = null;

const entries = computed<PaletteEntry[]>(() => {
  const base: PaletteEntry[] = [
    { id: 'overview', label: 'Fleet Overview', group: 'Operations', to: '/' },
    { id: 'hosts', label: 'Nodes & Clusters', group: 'Operations', to: '/hosts' },
    { id: 'clusters', label: 'Cluster Registry', group: 'Operations', to: '/hosts?tab=clusters' },
    { id: 'workloads', label: 'Workloads & Containers', group: 'Operations', to: '/workloads' },
    { id: 'logs', label: 'Live Log Stream', group: 'Operations', to: '/logs' },
    { id: 'alerts', label: 'Alerts & SLOs', group: 'Governance', to: '/alerts' },
    { id: 'backups', label: 'Encrypted Backup Vault', group: 'Governance', to: '/backups' },
    { id: 'automation', label: 'Automation Playbooks', group: 'Governance', to: '/automation' },
    {
      id: 'theme',
      label: `Switch to ${app.theme === 'dark' ? 'Light' : 'Dark'} Mode`,
      group: 'Preferences',
      action: () => app.toggleTheme(),
    },
  ];
  if (auth.isAdmin) {
    base.push({
      id: 'settings',
      label: 'Settings & Audit Ledger',
      group: 'Governance',
      to: '/settings',
    });
  }
  return base;
});

const filteredEntries = computed(() => {
  const q = query.value.trim().toLowerCase();
  if (!q) return entries.value;
  return entries.value.filter(
    (e) =>
      e.label.toLowerCase().includes(q) ||
      e.group.toLowerCase().includes(q) ||
      (e.to ? e.to.toLowerCase().includes(q) : false),
  );
});

watch(filteredEntries, () => {
  selectedIndex.value = 0;
});

function onKeydown(event: KeyboardEvent): void {
  if (!props.open) return;
  if (event.key === 'Escape') {
    event.preventDefault();
    emit('close');
  } else if (event.key === 'ArrowDown' && filteredEntries.value.length > 0) {
    event.preventDefault();
    selectedIndex.value = (selectedIndex.value + 1) % filteredEntries.value.length;
  } else if (event.key === 'ArrowUp' && filteredEntries.value.length > 0) {
    event.preventDefault();
    selectedIndex.value =
      (selectedIndex.value - 1 + filteredEntries.value.length) % filteredEntries.value.length;
  } else if (event.key === 'Enter') {
    const active = filteredEntries.value[selectedIndex.value];
    if (active) {
      event.preventDefault();
      void runEntry(active);
    }
  }
}

watch(
  () => props.open,
  async (isOpen) => {
    if (isOpen) {
      query.value = '';
      selectedIndex.value = 0;
      previousFocused =
        document.activeElement instanceof HTMLElement ? document.activeElement : null;
      window.addEventListener('keydown', onKeydown);
      await nextTick();
      inputRef.value?.focus();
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

async function runEntry(entry: PaletteEntry): Promise<void> {
  emit('close');
  if (entry.to) {
    await router.push(entry.to);
  } else if (entry.action) {
    entry.action();
  }
}
</script>

<template>
  <Teleport to="body">
    <div v-if="open" class="modal-backdrop" @click.self="emit('close')">
      <section
        class="modal-dialog palette-dialog"
        role="dialog"
        aria-modal="true"
        aria-label="Command Palette"
      >
        <div class="palette-input-row">
          <BaseIcon name="search" :size="16" class="palette-icon" />
          <label for="command-palette-input" class="sr-only">Search commands</label>
          <input
            id="command-palette-input"
            ref="inputRef"
            v-model="query"
            type="text"
            class="palette-input"
            placeholder="Navigate to route or run action..."
          />
          <button
            type="button"
            class="btn btn-ghost btn-xs"
            aria-label="Close command palette"
            @click="emit('close')"
          >
            Esc
          </button>
        </div>

        <ul class="palette-list" role="listbox" aria-label="Command results">
          <li v-if="filteredEntries.length === 0" class="palette-empty">
            No matching commands.
          </li>
          <li
            v-for="(entry, idx) in filteredEntries"
            :key="entry.id"
            role="option"
            :aria-selected="idx === selectedIndex"
          >
            <button
              type="button"
              class="palette-item"
              :class="{ 'is-selected': idx === selectedIndex }"
              @click="runEntry(entry)"
            >
              <span>{{ entry.label }}</span>
              <span class="badge badge-neutral font-mono">{{ entry.group }}</span>
            </button>
          </li>
        </ul>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.palette-dialog {
  width: min(520px, 95vw);
  padding: 0;
  overflow: hidden;
}

.palette-input-row {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 10px 14px;
  border-bottom: 1px solid var(--color-border-subtle);
}

.palette-icon {
  color: var(--text-muted);
}

.palette-input {
  flex: 1;
  border: 0;
  background: transparent;
  color: var(--text-primary);
  font-size: var(--text-body-md);
}

.palette-input:focus {
  outline: none;
}

.palette-list {
  list-style: none;
  margin: 0;
  padding: 8px;
  max-height: 320px;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.palette-item {
  width: 100%;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 9px 10px;
  border: 0;
  border-radius: var(--rounded-md);
  background: transparent;
  color: var(--text-primary);
  font-size: var(--text-body-sm);
  text-align: left;
}

.palette-item:hover,
.palette-item.is-selected {
  background-color: var(--color-surface-active);
}

.palette-empty {
  padding: 16px;
  text-align: center;
  color: var(--text-muted);
  font-size: var(--text-body-sm);
}
</style>
