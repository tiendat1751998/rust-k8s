<script setup lang="ts">
import { computed, nextTick, ref } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { useAuthStore } from '@/stores/authStore';
import { useAppStore } from '@/stores/appStore';
import BaseIcon from '@/components/common/BaseIcon.vue';

interface NavGroup {
  label: string;
  items: { to: string; label: string; icon: string; adminOnly?: boolean }[];
}

const NAV_GROUPS: NavGroup[] = [
  {
    label: 'Operations',
    items: [
      { to: '/', label: 'Overview', icon: 'overview' },
      { to: '/hosts', label: 'Nodes & Clusters', icon: 'hosts' },
      { to: '/workloads', label: 'Workloads', icon: 'workloads' },
      { to: '/logs', label: 'Log Stream', icon: 'logs' },
    ],
  },
  {
    label: 'Governance & Admin',
    items: [
      { to: '/alerts', label: 'Alerts & SLOs', icon: 'alerts' },
      { to: '/backups', label: 'Backups', icon: 'backups' },
      { to: '/automation', label: 'Automation', icon: 'automation' },
      { to: '/settings', label: 'Settings', icon: 'settings', adminOnly: true },
    ],
  },
];

const route = useRoute();
const router = useRouter();
const auth = useAuthStore();
const app = useAppStore();
const workspaceSelectRef = ref<HTMLSelectElement | null>(null);

const isCollapsedView = computed(
  () => app.sidebarCollapsed && !app.mobileSidebarOpen,
);

const userDisplay = computed(
  () => auth.user?.display_name || auth.user?.email || 'Operator',
);

function resolveLinkTarget(item: { to: string; adminOnly?: boolean }): string {
  if (item.adminOnly && !auth.isAdmin) {
    return '/settings?tab=security';
  }
  return item.to;
}

function isActive(path: string): boolean {
  if (path === '/') return route.path === '/';
  return route.path === path || route.path.startsWith(`${path}/`);
}

function onWorkspaceChange(event: Event): void {
  const nextId = (event.target as HTMLSelectElement).value;
  auth.setWorkspaceId(nextId);
  app.resetWorkspaceContext();
}

async function expandToSwitchWorkspace(): Promise<void> {
  if (app.sidebarCollapsed) {
    app.toggleSidebar();
  }
  await nextTick();
  workspaceSelectRef.value?.focus();
}

async function handleLogout(): Promise<void> {
  app.closeMobileSidebar();
  await auth.logout();
  await router.push('/login');
}
</script>

<template>
  <div
    v-if="app.mobileSidebarOpen"
    class="sidebar-mobile-backdrop"
    aria-hidden="true"
    @click="app.closeMobileSidebar()"
  />

  <aside
    class="app-sidebar"
    :class="{
      'is-collapsed': isCollapsedView,
      'is-mobile-open': app.mobileSidebarOpen,
    }"
    aria-label="Primary Sidebar"
  >
    <div class="sidebar-top">
      <div class="sidebar-brand">
        <router-link to="/" class="brand-wordmark" @click="app.closeMobileSidebar()">
          <span class="brand-icon-badge" aria-hidden="true">
            <BaseIcon name="shield" :size="14" />
          </span>
          <span v-if="!isCollapsedView" class="truncate">k8sagents-rust</span>
        </router-link>
        <button
          type="button"
          class="btn btn-ghost btn-xs collapse-btn"
          :aria-label="app.sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'"
          @click="app.toggleSidebar()"
        >
          <BaseIcon
            :name="app.sidebarCollapsed ? 'chevron-right' : 'chevron-left'"
            :size="15"
          />
        </button>
      </div>

      <nav class="sidebar-nav" aria-label="Primary Navigation">
        <div v-for="group in NAV_GROUPS" :key="group.label" class="sidebar-group">
          <div v-if="!isCollapsedView" class="sidebar-group-label">
            {{ group.label }}
          </div>
          <div class="sidebar-group-links">
            <router-link
              v-for="item in group.items"
              :key="item.to"
              :to="resolveLinkTarget(item)"
              class="sidebar-link"
              :class="{ 'is-active': isActive(item.to) }"
              :title="isCollapsedView ? item.label : undefined"
              @click="app.closeMobileSidebar()"
            >
              <BaseIcon :name="item.icon" :size="16" />
              <span v-if="!isCollapsedView" class="truncate">{{ item.label }}</span>
            </router-link>
          </div>
        </div>
      </nav>
    </div>

    <div class="sidebar-footer">
      <div class="sidebar-ws-bar">
        <div v-if="!isCollapsedView" class="ws-switcher">
          <label for="sidebar-workspace-select" class="ws-label font-mono">Workspace</label>
          <select
            id="sidebar-workspace-select"
            ref="workspaceSelectRef"
            :value="auth.workspaceId"
            class="select select-sm font-mono"
            aria-label="Active Workspace"
            @change="onWorkspaceChange"
          >
            <option
              v-for="ws in auth.availableWorkspaces"
              :key="ws.id"
              :value="ws.id"
            >
              {{ ws.name }}
            </option>
          </select>
        </div>
        <button
          v-else
          type="button"
          class="btn btn-ghost ws-collapsed-btn"
          aria-label="Expand sidebar to switch workspace"
          title="Expand sidebar to switch workspace"
          @click="expandToSwitchWorkspace"
        >
          <BaseIcon name="workloads" :size="16" />
        </button>
      </div>

      <div class="user-row" :class="{ 'is-collapsed': isCollapsedView }">
        <div v-if="!isCollapsedView" class="user-meta">
          <span class="user-name truncate">{{ userDisplay }}</span>
          <span class="badge badge-neutral font-mono">{{ auth.role }}</span>
        </div>
        <button
          type="button"
          class="btn btn-ghost btn-xs"
          aria-label="Sign out"
          title="Sign out"
          @click="handleLogout"
        >
          <BaseIcon name="logout" :size="15" />
        </button>
      </div>
    </div>
  </aside>
</template>

<style scoped>
.brand-icon-badge {
  width: 24px;
  height: 24px;
  border-radius: var(--rounded-md);
  background-color: var(--color-primary-subtle);
  color: var(--focus-ring);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.collapse-btn {
  width: 24px;
  padding: 0;
  flex-shrink: 0;
}

.app-sidebar.is-collapsed .brand-icon-badge {
  width: 22px;
  height: 22px;
}

.sidebar-ws-bar {
  display: flex;
  justify-content: center;
}

.ws-switcher {
  width: 100%;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.ws-label {
  font-size: 10px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--text-muted);
}

.ws-collapsed-btn {
  width: 34px;
  height: 32px;
  padding: 0;
}

.user-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding-top: 8px;
  border-top: 1px solid var(--color-border-subtle);
}

.user-row.is-collapsed {
  justify-content: center;
}

.user-meta {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}

.user-name {
  font-size: var(--text-caption);
  font-weight: 500;
  color: var(--text-primary);
}

@media (max-width: 767.98px) {
  .collapse-btn {
    display: none;
  }
}
</style>
