import { computed, ref } from 'vue';
import { defineStore } from 'pinia';
import { apiClient } from '@/api/client';
import {
  GOVERNANCE_MODE,
  WORKSPACE_ROLE_KIND,
  canBypassFourEyes as canBypassFourEyesPolicy,
  canUseSoloStepUpConfirmation,
  normalizeGovernanceMode,
  type GovernanceMode,
} from '@/api/governance';
import {
  evaluateAnyCapability,
  evaluateCapability,
  fetchMyPermissions,
  isValidEffectivePermissionsDto,
  type Capability,
  type EffectivePermissionsDto,
  type PermissionTarget,
} from '@/api/iam';
import { clearAllSwrCache } from '@/composables/useSwrQuery';

export type WorkspaceRole = 'admin' | 'operator' | 'viewer';

export interface WorkspaceSummary {
  id: string;
  slug?: string;
  name: string;
  role?: WorkspaceRole;
  governance_mode?: GovernanceMode;
  active_admin_count?: number;
  require_mfa?: boolean;
}

export interface AuthUserProfile {
  id: string;
  email: string;
  display_name: string;
  role: WorkspaceRole;
  workspace_id: string;
  totp_enabled: boolean;
  is_superadmin?: boolean;
  governance_mode?: GovernanceMode;
  active_admin_count?: number;
  require_mfa?: boolean;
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
  const permissions = ref<EffectivePermissionsDto | null>(null);
  let permissionsController: AbortController | null = null;

  const isAuthenticated = computed(() => Boolean(accessToken.value));
  const activeWorkspaceSummary = computed<WorkspaceSummary | null>(() => {
    const wsId = workspaceId.value;
    if (!wsId || !user.value?.workspaces) return null;
    return user.value.workspaces.find((w) => w.id === wsId) ?? null;
  });
  const role = computed<WorkspaceRole>(
    () => activeWorkspaceSummary.value?.role ?? user.value?.role ?? WORKSPACE_ROLE_KIND.VIEWER,
  );
  const isAdmin = computed(
    () => role.value === WORKSPACE_ROLE_KIND.ADMIN || Boolean(user.value?.is_superadmin),
  );
  const isOperatorOrHigher = computed(
    () => isAdmin.value || role.value === WORKSPACE_ROLE_KIND.OPERATOR,
  );
  const isCustomPolicyOnly = computed<boolean>(() => Boolean(permissions.value?.custom_policy_only));
  const effectivePermissions = computed<EffectivePermissionsDto>(() => {
    const active = permissions.value;
    if (active && (!workspaceId.value || !active.workspace_id || active.workspace_id === workspaceId.value)) {
      return active;
    }
    return {
      workspace_id: workspaceId.value,
      user_id: user.value?.id ?? '',
      base_role: role.value,
      is_superadmin: Boolean(user.value?.is_superadmin),
      custom_policy_only: false,
      api_key_max_role: null,
      allowed_cluster_ids: null,
      allowed_namespaces: null,
      assigned_roles: [],
      grants: [],
      effective_capabilities: [],
    };
  });
  const governanceMode = computed<GovernanceMode>(() => {
    if (activeWorkspaceSummary.value?.governance_mode !== undefined) {
      return normalizeGovernanceMode(activeWorkspaceSummary.value.governance_mode);
    }
    if (user.value?.workspace_id === workspaceId.value && user.value?.governance_mode !== undefined) {
      return normalizeGovernanceMode(user.value.governance_mode);
    }
    return GOVERNANCE_MODE.TEAM_FOUR_EYES;
  });
  const activeAdminCount = computed<number>(() => {
    if (typeof activeWorkspaceSummary.value?.active_admin_count === 'number') {
      return activeWorkspaceSummary.value.active_admin_count;
    }
    if (user.value?.workspace_id === workspaceId.value && typeof user.value?.active_admin_count === 'number') {
      return user.value.active_admin_count;
    }
    return 0;
  });
  const requireMfa = computed<boolean>(() => {
    if (typeof activeWorkspaceSummary.value?.require_mfa === 'boolean') {
      return activeWorkspaceSummary.value.require_mfa;
    }
    if (user.value?.workspace_id === workspaceId.value && typeof user.value?.require_mfa === 'boolean') {
      return user.value.require_mfa;
    }
    return false;
  });
  const isSoloDevops = computed<boolean>(
    () => governanceMode.value === GOVERNANCE_MODE.SOLO_DEVOPS,
  );
  const canBypassFourEyes = computed<boolean>(() =>
    canBypassFourEyesPolicy({ governanceMode: governanceMode.value, isAdmin: isAdmin.value }),
  );
  const canUseSoloStepUp = computed<boolean>(() =>
    canUseSoloStepUpConfirmation({
      governanceMode: governanceMode.value,
      isAdmin: isAdmin.value,
      totpEnabled: Boolean(user.value?.totp_enabled),
      requireMfa: requireMfa.value,
    }),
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
    const changed = normalized !== workspaceId.value;
    workspaceId.value = normalized;
    if (changed) {
      permissionsController?.abort();
      permissionsController = null;
      permissions.value = null;
    }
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

  function setPermissions(next: EffectivePermissionsDto | null): void {
    permissions.value = next;
  }

  function can(capability: Capability, target?: PermissionTarget): boolean {
    return evaluateCapability(effectivePermissions.value, capability, target);
  }

  function canAny(capabilities: readonly Capability[], target?: PermissionTarget): boolean {
    return evaluateAnyCapability(effectivePermissions.value, capabilities, target);
  }

  async function fetchPermissions(signal?: AbortSignal): Promise<EffectivePermissionsDto | null> {
    if (!accessToken.value || !workspaceId.value.trim()) {
      permissions.value = null;
      return null;
    }
    const targetWorkspace = workspaceId.value.trim();
    permissionsController?.abort();
    const ctrl = new AbortController();
    permissionsController = ctrl;
    const onExternalAbort = (): void => ctrl.abort();
    signal?.addEventListener('abort', onExternalAbort, { once: true });
    try {
      const res = await fetchMyPermissions(ctrl.signal);
      if (ctrl.signal.aborted || workspaceId.value.trim() !== targetWorkspace) {
        return null;
      }
      if (isValidEffectivePermissionsDto(res.data)) {
        permissions.value = res.data;
        return res.data;
      }
      return null;
    } catch {
      // Degrade gracefully to legacy role defaults when permissions endpoint is unavailable.
      return null;
    } finally {
      signal?.removeEventListener('abort', onExternalAbort);
      if (permissionsController === ctrl) {
        permissionsController = null;
      }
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

  function syncWorkspaceGovernance(
    id: string,
    patch: {
      name?: string;
      governance_mode?: GovernanceMode;
      active_admin_count?: number;
      require_mfa?: boolean;
    },
  ): void {
    if (!user.value) return;
    const cleanName = patch.name?.trim();
    const currentList = user.value.workspaces ?? [
      { id: workspaceId.value || id, name: cleanName || 'Active Workspace', role: role.value },
    ];
    const applyPatch = (entry: WorkspaceSummary): WorkspaceSummary => ({
      ...entry,
      ...(cleanName ? { name: cleanName } : {}),
      ...(patch.governance_mode !== undefined ? { governance_mode: patch.governance_mode } : {}),
      ...(typeof patch.active_admin_count === 'number'
        ? { active_admin_count: patch.active_admin_count }
        : {}),
      ...(typeof patch.require_mfa === 'boolean' ? { require_mfa: patch.require_mfa } : {}),
    });
    const found = currentList.some((w) => w.id === id);
    const nextList = found
      ? currentList.map((w) => (w.id === id ? applyPatch(w) : w))
      : [...currentList, applyPatch({ id, name: cleanName || 'Active Workspace', role: role.value })];
    const isActiveWs = id === workspaceId.value || id === user.value.workspace_id;
    user.value = {
      ...user.value,
      ...(isActiveWs && patch.governance_mode !== undefined
        ? { governance_mode: patch.governance_mode }
        : {}),
      ...(isActiveWs && typeof patch.active_admin_count === 'number'
        ? { active_admin_count: patch.active_admin_count }
        : {}),
      ...(isActiveWs && typeof patch.require_mfa === 'boolean'
        ? { require_mfa: patch.require_mfa }
        : {}),
      workspaces: nextList,
    };
  }

  async function refreshMe(): Promise<AuthUserProfile | null> {
    if (!accessToken.value) return null;
    try {
      const profile = await apiClient.fetchMe();
      if (profile && typeof profile.id === 'string' && profile.id.trim().length > 0) {
        setUser(profile);
        await fetchPermissions();
        return profile;
      }
      return null;
    } catch {
      return null;
    }
  }

  function clearSession(): void {
    permissionsController?.abort();
    permissionsController = null;
    accessToken.value = null;
    user.value = null;
    permissions.value = null;
    setWorkspaceId('');
    clearAllSwrCache();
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
        await fetchPermissions();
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
    permissions,
    effectivePermissions,
    isCustomPolicyOnly,
    isAuthenticated,
    role,
    isAdmin,
    isOperatorOrHigher,
    governanceMode,
    activeAdminCount,
    requireMfa,
    isSoloDevops,
    canBypassFourEyes,
    canUseSoloStepUp,
    availableWorkspaces,
    setAccessToken,
    setUser,
    setSession,
    setWorkspaceId,
    setPermissions,
    can,
    canAny,
    fetchPermissions,
    syncWorkspaceName,
    syncWorkspaceGovernance,
    refreshMe,
    clearSession,
    bootstrapSession,
    logout,
  };
});
