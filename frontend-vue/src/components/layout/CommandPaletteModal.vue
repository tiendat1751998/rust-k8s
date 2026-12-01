<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, watch } from 'vue';
import { useRouter } from 'vue-router';
import { listIncidents } from '@/api/alerts';
import { listPlaybooks } from '@/api/automation';
import { listClusters, listHosts } from '@/api/hosts';
import { listWorkloads } from '@/api/workloads';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import { useTerminalStore } from '@/stores/terminalStore';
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
const terminalStore = useTerminalStore();

const query = ref('');
const selectedIndex = ref(0);
const loadingLive = ref(false);
const liveEntries = ref<PaletteEntry[]>([]);
const inputRef = ref<HTMLInputElement | null>(null);
let previousFocused: HTMLElement | null = null;
let fetchController: AbortController | null = null;

function cancelLiveFetch(): void {
  if (fetchController) {
    fetchController.abort();
    fetchController = null;
  }
}

async function loadLiveEntities(): Promise<void> {
  if (!auth.isAuthenticated || !auth.workspaceId.trim()) {
    liveEntries.value = [];
    return;
  }
  cancelLiveFetch();
  const controller = new AbortController();
  fetchController = controller;
  loadingLive.value = true;

  try {
    const [hostsRes, clustersRes, workloadsRes, incidentsRes, playbooksRes] =
      await Promise.all([
        listHosts({ limit: 25 }, controller.signal).catch(() => null),
        listClusters(25, controller.signal).catch(() => null),
        listWorkloads({ limit: 25 }, controller.signal).catch(() => null),
        listIncidents({ status: 'open', limit: 15 }, controller.signal).catch(() => null),
        listPlaybooks({ limit: 15 }, controller.signal).catch(() => null),
      ]);

    if (controller.signal.aborted) return;

    const dynamic: PaletteEntry[] = [];

    if (hostsRes && Array.isArray(hostsRes.data)) {
      for (const h of hostsRes.data) {
        dynamic.push({
          id: `host:${h.id}`,
          label: `${h.hostname} (${h.status})`,
          group: 'Host',
          to: `/hosts?tab=hosts&q=${encodeURIComponent(h.hostname)}`,
        });
      }
    }

    if (clustersRes && Array.isArray(clustersRes.data)) {
      for (const c of clustersRes.data) {
        dynamic.push({
          id: `cluster:${c.id}`,
          label: `${c.name} (${c.kind})`,
          group: 'Cluster',
          to: `/hosts?tab=clusters&q=${encodeURIComponent(c.name)}`,
        });
      }
    }

    if (workloadsRes?.data && Array.isArray(workloadsRes.data.items)) {
      for (const w of workloadsRes.data.items) {
        const nsSuffix = w.namespace ? ` · ${w.namespace}` : '';
        dynamic.push({
          id: `workload:${w.id}`,
          label: `${w.name}${nsSuffix}`,
          group: 'Workload',
          to: '/workloads',
        });
      }
    }

    if (incidentsRes && Array.isArray(incidentsRes.data)) {
      for (const inc of incidentsRes.data) {
        dynamic.push({
          id: `incident:${inc.id}`,
          label: inc.title,
          group: 'Incident',
          to: `/alerts?tab=incidents&incident=${encodeURIComponent(inc.id)}`,
        });
      }
    }

    if (playbooksRes && Array.isArray(playbooksRes.data)) {
      for (const pb of playbooksRes.data) {
        dynamic.push({
          id: `playbook:${pb.id}`,
          label: pb.name,
          group: 'Playbook',
          to: '/automation',
        });
      }
    }

    liveEntries.value = dynamic;
  } finally {
    if (fetchController === controller) {
      fetchController = null;
    }
    loadingLive.value = false;
  }
}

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
  if (terminalStore.tabs.length > 0) {
    const isCollapsed = terminalStore.dockMode === 'minimized' || terminalStore.dockMode === 'hidden';
    base.push({
      id: 'toggle-dock',
      label: isCollapsed ? 'Show Terminal Dock' : 'Minimize Terminal Dock',
      group: 'Terminal',
      action: () => terminalStore.setDockMode(isCollapsed ? 'open' : 'minimized'),
    });
  }
  return [...base, ...liveEntries.value];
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
      void loadLiveEntities();
      await nextTick();
      inputRef.value?.focus();
    } else {
      cancelLiveFetch();
      liveEntries.value = [];
      window.removeEventListener('keydown', onKeydown);
      previousFocused?.focus();
      previousFocused = null;
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  cancelLiveFetch();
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
            placeholder="Jump to route, host, workload, playbook..."
          />
          <span v-if="loadingLive" class="spinner" aria-hidden="true" />
          <button
            type="button"
            class="btn btn-ghost btn-xs palette-esc-btn"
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
              <span class="truncate">{{ entry.label }}</span>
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
  width: min(560px, 95vw);
  padding: 0;
  overflow: hidden;
}

.palette-input-row {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 12px 14px;
  border-bottom: 1px solid var(--color-border-subtle);
}

.palette-esc-btn {
  height: 22px;
  padding: 0 6px;
  background-color: var(--surface-1);
  border: 1px solid var(--color-border-subtle);
  border-radius: 4px;
  font-family: var(--font-mono);
  font-size: 10.5px;
  color: var(--text-muted);
}

.palette-icon {
  color: var(--text-muted);
}

.palette-input {
  flex: 1;
  min-width: 0;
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
  max-height: 360px;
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
