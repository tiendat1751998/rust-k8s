<script setup lang="ts">
import { computed, nextTick, ref } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { ROUTE_CAPABILITY_MAP, type Capability } from '@/api/iam';
import { useAuthStore } from '@/stores/authStore';
import { useAppStore } from '@/stores/appStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import { PAGE_SELECT_UI } from '@/utils/selectUi';

interface NavItem {
  to: string;
  label: string;
  icon: string;
  adminOnly?: boolean;
  requiredAnyCapabilities?: readonly Capability[];
}

interface NavGroup {
  label: string;
  items: NavItem[];
}

const NAV_GROUPS: NavGroup[] = [
  {
    label: 'Operations',
    items: [
      { to: '/', label: 'Overview', icon: 'overview', requiredAnyCapabilities: ROUTE_CAPABILITY_MAP['/'] },
      { to: '/hosts', label: 'Nodes & Clusters', icon: 'hosts', requiredAnyCapabilities: ROUTE_CAPABILITY_MAP['/hosts'] },
      { to: '/workloads', label: 'Workloads', icon: 'workloads', requiredAnyCapabilities: ROUTE_CAPABILITY_MAP['/workloads'] },
      { to: '/networking', label: 'Ingress & Network', icon: 'network', requiredAnyCapabilities: ROUTE_CAPABILITY_MAP['/networking'] },
      { to: '/databases', label: 'Databases & Cache', icon: 'database', requiredAnyCapabilities: ROUTE_CAPABILITY_MAP['/databases'] },
      { to: '/logs', label: 'Logs & Traces', icon: 'logs', requiredAnyCapabilities: ROUTE_CAPABILITY_MAP['/logs'] },
    ],
  },
  {
    label: 'DevOps & Delivery',
    items: [
      { to: '/github', label: 'GitHub & GitOps', icon: 'git-branch', requiredAnyCapabilities: ROUTE_CAPABILITY_MAP['/github'] },
      { to: '/cicd', label: 'CI/CD & Registries', icon: 'git-merge', requiredAnyCapabilities: ROUTE_CAPABILITY_MAP['/cicd'] },
      { to: '/automation', label: 'Automation & Fleet', icon: 'automation', requiredAnyCapabilities: ROUTE_CAPABILITY_MAP['/automation'] },
    ],
  },
  {
    label: 'DevSecOps & Governance',
    items: [
      { to: '/security', label: 'Security & Threat', icon: 'shield-check', requiredAnyCapabilities: ROUTE_CAPABILITY_MAP['/security'] },
      { to: '/alerts', label: 'Alerts & Incidents', icon: 'alerts', requiredAnyCapabilities: ROUTE_CAPABILITY_MAP['/alerts'] },
      { to: '/backups', label: 'Backups & DR', icon: 'backups', requiredAnyCapabilities: ROUTE_CAPABILITY_MAP['/backups'] },
      {
        to: '/settings',
        label: 'Settings & IAM',
        icon: 'settings',
        adminOnly: true,
        requiredAnyCapabilities: ROUTE_CAPABILITY_MAP['/settings'],
      },
    ],
  },
];

const route = useRoute();
const router = useRouter();
const auth = useAuthStore();
const app = useAppStore();
const workspaceSelectRef = ref<{ triggerRef?: HTMLElement | null } | null>(null);

const isCollapsedView = computed(
  () => app.sidebarCollapsed && !app.mobileSidebarOpen,
);

const userDisplay = computed(
  () => auth.user?.display_name || auth.user?.email || 'Operator',
);

const workspaceOptions = computed(() => {
  if (auth.availableWorkspaces.length > 0) {
    return auth.availableWorkspaces;
  }
  return auth.workspaceId ? [{ id: auth.workspaceId, name: auth.workspaceId }] : [];
});

function isItemVisible(item: NavItem): boolean {
  if (item.to === '/settings' && !auth.isCustomPolicyOnly) {
    // Preserve personal security settings link (?tab=security) for legacy non-admin members.
    return true;
  }
  if (!item.requiredAnyCapabilities || item.requiredAnyCapabilities.length === 0) {
    return true;
  }
  return auth.canAny(item.requiredAnyCapabilities);
}

const visibleNavGroups = computed<NavGroup[]>(() =>
  NAV_GROUPS.map((group) => ({
    label: group.label,
    items: group.items.filter(isItemVisible),
  })).filter((group) => group.items.length > 0),
);

const brandHomeTarget = computed<string>(() => {
  const firstVisible = visibleNavGroups.value[0]?.items[0];
  if (firstVisible) return resolveLinkTarget(firstVisible);
  return auth.isCustomPolicyOnly ? '/settings?tab=security' : '/';
});

function resolveLinkTarget(item: NavItem): string {
  if (item.adminOnly && !auth.isAdmin && !auth.canAny(item.requiredAnyCapabilities ?? [])) {
    return '/settings?tab=security';
  }
  return item.to;
}

function isActive(path: string): boolean {
  if (path === '/') return route.path === '/';
  return route.path === path || route.path.startsWith(`${path}/`);
}

function onWorkspaceChange(nextId: unknown): void {
  if (typeof nextId !== 'string' || !nextId.trim() || nextId === auth.workspaceId) return;
  auth.setWorkspaceId(nextId);
  app.resetWorkspaceContext();
  if (auth.isAuthenticated) {
    void auth.refreshMe();
  }
}

async function expandToSwitchWorkspace(): Promise<void> {
  if (app.sidebarCollapsed) {
    app.toggleSidebar();
  }
  await nextTick();
  const el =
    workspaceSelectRef.value?.triggerRef ??
    document.getElementById('sidebar-workspace-select');
  el?.focus();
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
        <router-link :to="brandHomeTarget" class="brand-wordmark" @click="app.closeMobileSidebar()">
          <span
            class="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-[var(--color-border-strong)] bg-[var(--surface-2)] text-[var(--color-primary)] shadow-[var(--shadow-nav-active)]"
            aria-hidden="true"
          >
            <BaseIcon name="shield" :size="14" />
          </span>
          <span v-if="!isCollapsedView" class="truncate">k8sagents-rust</span>
        </router-link>
        <button
          type="button"
          class="btn btn-ghost btn-xs icon-btn collapse-btn w-7 h-7"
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
        <div v-for="group in visibleNavGroups" :key="group.label" class="sidebar-group">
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
              <BaseIcon
                :name="item.icon"
                :size="16"
                :class="isActive(item.to) ? 'text-[var(--color-primary)]' : ''"
              />
              <span v-if="!isCollapsedView" class="truncate">{{ item.label }}</span>
            </router-link>
          </div>
        </div>
      </nav>
    </div>

    <div class="sidebar-footer">
      <div
        v-if="!isCollapsedView"
        class="flex flex-col gap-2 rounded-xl border border-[var(--color-border-subtle)] bg-[var(--surface-1)] p-2.5"
      >
        <div class="flex w-full flex-col gap-1">
          <label
            for="sidebar-workspace-select"
            class="font-mono text-[10px] font-semibold uppercase tracking-wider text-[var(--text-muted)]"
          >
            Workspace
          </label>
          <USelectMenu
            id="sidebar-workspace-select"
            ref="workspaceSelectRef"
            :model-value="auth.workspaceId"
            :items="workspaceOptions"
            value-key="id"
            label-key="name"
            :search-input="false"
            size="xs"
            color="neutral"
            variant="outline"
            aria-label="Active Workspace"
            class="w-full font-mono text-xs"
            :ui="{
              ...PAGE_SELECT_UI,
              base: `${PAGE_SELECT_UI.base} w-full min-w-0 h-8 min-h-8 max-md:h-11 max-md:min-h-11 rounded-lg bg-[var(--bg-btn-tonal)] border border-transparent text-[var(--text-primary)] hover:bg-[var(--bg-btn-tonal-hover)] hover:border-[var(--color-border-subtle)]`,
              content:
                'z-[60] rounded-xl bg-[var(--bg-elevated)] border border-[var(--color-border-strong)] shadow-[var(--shadow-drawer)]',
            }"
            @update:model-value="onWorkspaceChange"
          />
        </div>

        <div class="flex items-center justify-between gap-2 border-t border-[var(--color-border-subtle)] pt-2">
          <div class="flex min-w-0 flex-1 flex-col gap-1" data-testid="sidebar-user-identity">
            <span class="truncate text-xs font-medium leading-tight text-[var(--text-primary)]">
              {{ userDisplay }}
            </span>
            <span
              class="inline-flex w-fit items-center rounded border border-[var(--color-border-subtle)] bg-[var(--surface-2)] px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase leading-none tracking-wider text-[var(--text-muted)]"
              data-testid="sidebar-user-role"
            >
              {{ auth.role }}
            </span>
          </div>
          <button
            type="button"
            class="btn btn-ghost btn-xs icon-btn shrink-0 max-md:w-11 max-md:min-w-11 max-md:h-11 max-md:min-h-11"
            aria-label="Sign out"
            title="Sign out"
            @click="handleLogout"
          >
            <BaseIcon name="logout" :size="15" />
          </button>
        </div>
      </div>

      <div v-else class="flex flex-col items-center gap-2">
        <button
          type="button"
          class="btn btn-ghost h-9 w-[36px] p-0"
          aria-label="Expand sidebar to switch workspace"
          title="Expand sidebar to switch workspace"
          @click="expandToSwitchWorkspace"
        >
          <BaseIcon name="workloads" :size="16" />
        </button>
        <button
          type="button"
          class="btn btn-ghost btn-xs icon-btn shrink-0 max-md:w-11 max-md:min-w-11 max-md:h-11 max-md:min-h-11"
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
.collapse-btn {
  width: 28px;
  height: 28px;
  min-width: 28px;
  padding: 0;
  flex-shrink: 0;
}

@media (max-width: 767.98px) {
  .collapse-btn {
    display: none;
  }
}
</style>
