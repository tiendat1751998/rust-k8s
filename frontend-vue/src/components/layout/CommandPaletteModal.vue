<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, watch } from 'vue';
import { useRouter } from 'vue-router';
import { listIncidents } from '@/api/alerts';
import { listPlaybooks } from '@/api/automation';
import { listClusters, listHosts } from '@/api/hosts';
import { CAPABILITY } from '@/api/iam';
import { listWorkloads } from '@/api/workloads';
import { canAccessRoute } from '@/router';
import { THEME_MODE, useAppStore } from '@/stores/appStore';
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
        auth.can(CAPABILITY.HOSTS_READ)
          ? listHosts({ limit: 25 }, controller.signal).catch(() => null)
          : Promise.resolve(null),
        auth.can(CAPABILITY.K8S_READ)
          ? listClusters(25, controller.signal).catch(() => null)
          : Promise.resolve(null),
        auth.canAny([CAPABILITY.DOCKER_READ, CAPABILITY.K8S_READ])
          ? listWorkloads({ limit: 25 }, controller.signal).catch(() => null)
          : Promise.resolve(null),
        auth.can(CAPABILITY.ALERTS_READ)
          ? listIncidents({ status: 'open', limit: 15 }, controller.signal).catch(() => null)
          : Promise.resolve(null),
        auth.can(CAPABILITY.AUTOMATION_READ)
          ? listPlaybooks({ limit: 15 }, controller.signal).catch(() => null)
          : Promise.resolve(null),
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
  const routeEntries: PaletteEntry[] = [
    { id: 'overview', label: 'Fleet Overview', group: 'Operations', to: '/' },
    { id: 'hosts', label: 'Nodes & Clusters', group: 'Operations', to: '/hosts' },
    ...(auth.canAny([CAPABILITY.K8S_READ, CAPABILITY.POSTGRES_READ])
      ? [{ id: 'clusters', label: 'Cluster Registry', group: 'Operations', to: '/hosts?tab=clusters' }]
      : []),
    { id: 'workloads', label: 'Workloads & Containers', group: 'Operations', to: '/workloads' },
    { id: 'networking', label: 'Ingress & Network', group: 'Operations', to: '/networking' },
    { id: 'databases', label: 'Databases & Cache', group: 'Operations', to: '/databases' },
    { id: 'logs', label: 'Logs & Traces', group: 'Operations', to: '/logs' },
    { id: 'github', label: 'GitHub & GitOps', group: 'DevOps & Delivery', to: '/github' },
    { id: 'cicd', label: 'CI/CD & Registries', group: 'DevOps & Delivery', to: '/cicd' },
    { id: 'automation', label: 'Automation & Fleet', group: 'DevOps & Delivery', to: '/automation' },
    { id: 'security', label: 'Security & Threat', group: 'DevSecOps & Governance', to: '/security' },
    { id: 'alerts', label: 'Alerts & Incidents', group: 'DevSecOps & Governance', to: '/alerts' },
    { id: 'backups', label: 'Backups & DR', group: 'DevSecOps & Governance', to: '/backups' },
    { id: 'settings', label: 'Settings & IAM', group: 'DevSecOps & Governance', to: '/settings' },
  ];

  const permittedRoutes = routeEntries.filter((e) => !e.to || canAccessRoute(auth, e.to));
  const permittedLive = liveEntries.value.filter((e) => !e.to || canAccessRoute(auth, e.to));

  const actions: PaletteEntry[] = [
    {
      id: 'theme',
      label: `Switch to ${app.theme === THEME_MODE.DARK ? 'Light' : 'Dark'} Mode`,
      group: 'Preferences',
      action: () => app.toggleTheme(),
    },
  ];
  if (terminalStore.tabs.length > 0) {
    const isCollapsed = terminalStore.dockMode === 'minimized' || terminalStore.dockMode === 'hidden';
    actions.push({
      id: 'toggle-dock',
      label: isCollapsed ? 'Show Terminal Dock' : 'Minimize Terminal Dock',
      group: 'Terminal',
      action: () => terminalStore.setDockMode(isCollapsed ? 'open' : 'minimized'),
    });
  }
  return [...permittedRoutes, ...actions, ...permittedLive];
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
        class="modal-dialog w-[min(560px,95vw)] overflow-hidden rounded-xl border-[var(--color-border-strong)] bg-[var(--bg-elevated)] p-0 shadow-[var(--shadow-drawer)]"
        role="dialog"
        aria-modal="true"
        aria-label="Command Palette"
      >
        <div
          class="flex items-center gap-2.5 border-b border-[var(--color-border-subtle)] bg-[var(--bg-field)] px-4 py-3"
        >
          <BaseIcon name="search" :size="16" class="shrink-0 text-[var(--text-muted)]" />
          <label for="command-palette-input" class="sr-only">Search commands</label>
          <input
            id="command-palette-input"
            ref="inputRef"
            v-model="query"
            type="text"
            class="h-7 flex-1 border-0 bg-transparent text-sm text-[var(--text-primary)] outline-none placeholder:text-[var(--text-muted)]"
            placeholder="Jump to route, host, workload, playbook..."
          />
          <span v-if="loadingLive" class="spinner" aria-hidden="true" />
          <button
            type="button"
            class="btn btn-ghost btn-xs font-mono text-[11px]"
            aria-label="Close command palette"
            @click="emit('close')"
          >
            Esc
          </button>
        </div>

        <ul
          class="m-0 flex max-h-[340px] list-none flex-col gap-1 overflow-y-auto p-2"
          role="listbox"
          aria-label="Command results"
        >
          <li
            v-if="filteredEntries.length === 0"
            class="px-3 py-6 text-center text-[13px] text-[var(--text-muted)]"
          >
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
              class="palette-item flex w-full items-center justify-between gap-2.5 rounded-lg px-3 py-2 text-left text-[13px] text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-tonal-subtle)]"
              :class="
                idx === selectedIndex
                  ? 'is-selected border border-[var(--border-pill-sky)] bg-[var(--bg-pill-sky)]'
                  : 'border border-transparent bg-transparent'
              "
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
