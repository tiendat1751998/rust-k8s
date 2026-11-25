import { computed, ref } from 'vue';
import { defineStore } from 'pinia';
import { apiClient } from '@/api/client';

export type WorkspaceRole = 'admin' | 'operator' | 'viewer';

export interface WorkspaceSummary {
  id: string;
  slug?: string;
  name: string;
  role?: WorkspaceRole;
}

export interface AuthUserProfile {
  id: string;
  email: string;
  display_name: string;
  role: WorkspaceRole;
  workspace_id: string;
  totp_enabled: boolean;
  is_superadmin?: boolean;
  workspaces?: WorkspaceSummary[];
}

const WORKSPACE_STORAGE_KEY = 'k8sagents_workspace_id';

function loadSavedWorkspaceId(): string {
  try {
    const saved = localStorage.getItem(WORKSPACE_STORAGE_KEY);
    if (saved && saved.trim().length > 0) {
      return saved.trim();
    }
  } catch {
    // Storage may be unavailable in restricted contexts.
  }
  return '';
}

let activeBootstrap: Promise<boolean> | null = null;

export const useAuthStore = defineStore('auth', () => {
  const accessToken = ref<string | null>(null);
  const user = ref<AuthUserProfile | null>(null);
  const workspaceId = ref<string>(loadSavedWorkspaceId());
  const bootstrapped = ref<boolean>(false);

  const isAuthenticated = computed(() => Boolean(accessToken.value));
  const role = computed<WorkspaceRole>(() => user.value?.role ?? 'viewer');
  const isAdmin = computed(
    () => user.value?.role === 'admin' || Boolean(user.value?.is_superadmin),
  );
  const isOperatorOrHigher = computed(
    () => isAdmin.value || user.value?.role === 'operator',
  );
  const availableWorkspaces = computed<WorkspaceSummary[]>(() => {
    if (user.value?.workspaces && user.value.workspaces.length > 0) {
      return user.value.workspaces;
    }
    return workspaceId.value
      ? [{ id: workspaceId.value, name: 'Active Workspace', role: role.value }]
      : [];
  });

  function setAccessToken(token: string | null): void {
    accessToken.value = token;
  }

  function setUser(profile: AuthUserProfile | null): void {
    user.value = profile;
    if (profile?.workspace_id) {
      setWorkspaceId(profile.workspace_id);
    }
  }

  function setSession(token: string, profile?: AuthUserProfile | null): void {
    accessToken.value = token;
    if (profile) {
      user.value = profile;
      setWorkspaceId(profile.workspace_id ?? '');
    } else {
      user.value = null;
      setWorkspaceId('');
    }
    bootstrapped.value = true;
  }

  function setWorkspaceId(id: string): void {
    const normalized = id.trim();
    workspaceId.value = normalized;
    try {
      if (normalized) {
        localStorage.setItem(WORKSPACE_STORAGE_KEY, normalized);
      } else {
        localStorage.removeItem(WORKSPACE_STORAGE_KEY);
      }
    } catch {
      // Ignore storage persistence errors when quota/privacy blocks localStorage.
    }
  }

  function syncWorkspaceName(id: string, name: string): void {
    const trimmed = name.trim();
    if (!trimmed || !user.value) return;
    const currentList = user.value.workspaces ?? [
      { id: workspaceId.value, name: trimmed, role: role.value },
    ];
    const found = currentList.some((w) => w.id === id);
    const nextList = found
      ? currentList.map((w) => (w.id === id ? { ...w, name: trimmed } : w))
      : [...currentList, { id, name: trimmed, role: role.value }];
    user.value = { ...user.value, workspaces: nextList };
  }

  function clearSession(): void {
    accessToken.value = null;
    user.value = null;
    setWorkspaceId('');
    bootstrapped.value = true;
  }

  async function bootstrapSession(): Promise<boolean> {
    if (bootstrapped.value) {
      return isAuthenticated.value;
    }
    if (activeBootstrap) {
      return activeBootstrap;
    }

    activeBootstrap = (async () => {
      try {
        const refreshed = await apiClient.refreshAccessToken();
        if (!refreshed) {
          clearSession();
          return false;
        }
        setAccessToken(refreshed);
        const profile = await apiClient.fetchMe();
        setUser(profile);
        bootstrapped.value = true;
        return true;
      } catch {
        clearSession();
        return false;
      } finally {
        activeBootstrap = null;
      }
    })();

    return activeBootstrap;
  }

  async function logout(): Promise<void> {
    try {
      if (accessToken.value) {
        await apiClient.logout();
      }
    } catch {
      // Best-effort server revocation; always clear local session state.
    } finally {
      clearSession();
    }
  }

  return {
    accessToken,
    user,
    workspaceId,
    bootstrapped,
    isAuthenticated,
    role,
    isAdmin,
    isOperatorOrHigher,
    availableWorkspaces,
    setAccessToken,
    setUser,
    setSession,
    setWorkspaceId,
    syncWorkspaceName,
    clearSession,
    bootstrapSession,
    logout,
  };
});
