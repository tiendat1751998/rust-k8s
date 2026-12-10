import { ref } from 'vue';
import { defineStore } from 'pinia';
import { listIncidents, type IncidentDto } from '@/api/alerts';
import { SOLO_DIRECT_CONFIRMATION_TOKEN } from '@/api/governance';

const INCIDENTS_DEDUP_TTL_MS = 10_000;
const INCIDENT_STATE = {
  OPEN: 'open',
} as const;

export const THEME_MODE = {
  DARK: 'dark',
  LIGHT: 'light',
} as const;

export type ThemeMode = (typeof THEME_MODE)[keyof typeof THEME_MODE];

export interface StepUpPromptState {
  actionSummary: string;
  resourceId?: string;
  action?: string;
  targetId?: string;
  allowSoloTransition?: boolean;
  forceTotp?: boolean;
  submitting: boolean;
  error: string | null;
  resolve: (token: string | null) => void;
}

const THEME_STORAGE_KEY = 'k8sagents_theme';

function applyDocumentTheme(mode: ThemeMode): void {
  if (typeof document === 'undefined') return;
  const root = document.documentElement;
  root.setAttribute('data-theme', mode);
  root.classList.toggle(THEME_MODE.DARK, mode === THEME_MODE.DARK);
  root.classList.toggle(THEME_MODE.LIGHT, mode === THEME_MODE.LIGHT);
}

function loadSavedTheme(): ThemeMode {
  try {
    const saved = localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === THEME_MODE.LIGHT || saved === THEME_MODE.DARK) {
      return saved;
    }
  } catch {
    // Fallback to dark theme when storage is restricted.
  }
  return THEME_MODE.DARK;
}

export const useAppStore = defineStore('app', () => {
  const theme = ref<ThemeMode>(loadSavedTheme());
  const sidebarCollapsed = ref<boolean>(false);
  const mobileSidebarOpen = ref<boolean>(false);
  const commandPaletteOpen = ref<boolean>(false);
  const approvalsInboxOpen = ref<boolean>(false);
  const selectedClusterId = ref<string>('all');
  const selectedNamespace = ref<string>('all');
  const availableClusters = ref<{ id: string; name: string }[]>([]);
  const availableNamespaces = ref<string[]>([]);
  const alertCount = ref<number>(0);
  const openIncidents = ref<IncidentDto[]>([]);
  const openIncidentsLoaded = ref<boolean>(false);
  const stepUpPrompt = ref<StepUpPromptState | null>(null);

  let incidentsFetchedAt = 0;
  let incidentsEpoch = 0;
  let inFlightIncidents: {
    promise: Promise<IncidentDto[]>;
    controller: AbortController;
    totalSignals: number;
    abortedSignals: number;
    hasNonCancellable: boolean;
  } | null = null;

  function initTheme(): void {
    const current = loadSavedTheme();
    theme.value = current;
    applyDocumentTheme(current);
  }

  function setTheme(mode: ThemeMode): void {
    theme.value = mode;
    applyDocumentTheme(mode);
    try {
      localStorage.setItem(THEME_STORAGE_KEY, mode);
    } catch {
      // Ignore storage persistence errors.
    }
  }

  function toggleTheme(): void {
    setTheme(theme.value === THEME_MODE.DARK ? THEME_MODE.LIGHT : THEME_MODE.DARK);
  }

  function toggleSidebar(): void {
    sidebarCollapsed.value = !sidebarCollapsed.value;
  }

  function openMobileSidebar(): void {
    mobileSidebarOpen.value = true;
  }

  function closeMobileSidebar(): void {
    mobileSidebarOpen.value = false;
  }

  function openCommandPalette(): void {
    commandPaletteOpen.value = true;
  }

  function closeCommandPalette(): void {
    commandPaletteOpen.value = false;
  }

  function openApprovalsInbox(): void {
    approvalsInboxOpen.value = true;
  }

  function closeApprovalsInbox(): void {
    approvalsInboxOpen.value = false;
  }

  function resetWorkspaceContext(): void {
    selectedClusterId.value = 'all';
    selectedNamespace.value = 'all';
    availableClusters.value = [];
    availableNamespaces.value = [];
    alertCount.value = 0;
    openIncidents.value = [];
    openIncidentsLoaded.value = false;
    incidentsFetchedAt = 0;
    incidentsEpoch += 1;
    if (inFlightIncidents) {
      inFlightIncidents.controller.abort();
      inFlightIncidents = null;
    }
    approvalsInboxOpen.value = false;
    cancelStepUp();
  }

  function removeOpenIncident(incidentId: string): void {
    openIncidents.value = openIncidents.value.filter((item) => item.id !== incidentId);
    alertCount.value = openIncidents.value.length;
  }

  async function refreshOpenIncidents(opts?: {
    force?: boolean;
    signal?: AbortSignal;
  }): Promise<IncidentDto[]> {
    const force = Boolean(opts?.force);
    const callerSignal = opts?.signal;
    if (callerSignal?.aborted) {
      return openIncidents.value;
    }

    if (
      !force &&
      openIncidentsLoaded.value &&
      Date.now() - incidentsFetchedAt < INCIDENTS_DEDUP_TTL_MS
    ) {
      return openIncidents.value;
    }

    if (force && inFlightIncidents) {
      inFlightIncidents.controller.abort();
      inFlightIncidents = null;
    }

    if (!inFlightIncidents) {
      const controller = new AbortController();
      const myEpoch = ++incidentsEpoch;
      const entry = {
        controller,
        totalSignals: 0,
        abortedSignals: 0,
        hasNonCancellable: false,
        promise: Promise.resolve<IncidentDto[]>([]),
      };
      entry.promise = listIncidents({ status: INCIDENT_STATE.OPEN, limit: 100 }, controller.signal)
        .then((res) => {
          if (myEpoch !== incidentsEpoch || controller.signal.aborted) {
            return openIncidents.value;
          }
          const raw = Array.isArray(res.data) ? res.data : [];
          const filtered = raw.filter(
            (item) => item.status === undefined || item.status === INCIDENT_STATE.OPEN,
          );
          openIncidents.value = filtered;
          alertCount.value = filtered.length;
          openIncidentsLoaded.value = true;
          incidentsFetchedAt = Date.now();
          return filtered;
        })
        .finally(() => {
          if (inFlightIncidents === entry) {
            inFlightIncidents = null;
          }
        });
      inFlightIncidents = entry;
    }

    const active = inFlightIncidents;
    if (callerSignal) {
      active.totalSignals += 1;
      callerSignal.addEventListener(
        'abort',
        () => {
          active.abortedSignals += 1;
          if (!active.hasNonCancellable && active.abortedSignals >= active.totalSignals) {
            active.controller.abort();
            if (inFlightIncidents === active) {
              inFlightIncidents = null;
            }
          }
        },
        { once: true },
      );
    } else {
      active.hasNonCancellable = true;
    }

    return active.promise;
  }

  function requestStepUp(opts: {
    actionSummary: string;
    resourceId?: string;
    action?: string;
    targetId?: string;
    allowSoloTransition?: boolean;
    forceTotp?: boolean;
  }): Promise<string | null> {
    if (stepUpPrompt.value) {
      stepUpPrompt.value.resolve(null);
      stepUpPrompt.value = null;
    }

    return new Promise((resolve) => {
      stepUpPrompt.value = {
        actionSummary: opts.actionSummary,
        resourceId: opts.resourceId,
        action: opts.action,
        targetId: opts.targetId,
        allowSoloTransition: opts.allowSoloTransition,
        forceTotp: opts.forceTotp,
        submitting: false,
        error: null,
        resolve,
      };
    });
  }

  function confirmSoloDirect(): void {
    const active = stepUpPrompt.value;
    if (!active || active.submitting || active.forceTotp) return;
    const resolver = active.resolve;
    stepUpPrompt.value = null;
    resolver(SOLO_DIRECT_CONFIRMATION_TOKEN);
  }

  async function submitStepUpCode(
    code: string,
    verifier: (totpCode: string, action?: string, targetId?: string) => Promise<string>,
  ): Promise<void> {
    const active = stepUpPrompt.value;
    if (!active) return;

    active.submitting = true;
    active.error = null;
    try {
      const token = await verifier(code, active.action, active.targetId);
      const resolver = active.resolve;
      stepUpPrompt.value = null;
      resolver(token);
    } catch (err) {
      active.submitting = false;
      active.error =
        err instanceof Error && err.message
          ? err.message
          : 'Invalid or expired authenticator code.';
    }
  }

  function cancelStepUp(): void {
    const active = stepUpPrompt.value;
    if (!active) return;
    stepUpPrompt.value = null;
    active.resolve(null);
  }

  return {
    theme,
    sidebarCollapsed,
    mobileSidebarOpen,
    commandPaletteOpen,
    approvalsInboxOpen,
    selectedClusterId,
    selectedNamespace,
    availableClusters,
    availableNamespaces,
    alertCount,
    openIncidents,
    openIncidentsLoaded,
    stepUpPrompt,
    initTheme,
    setTheme,
    toggleTheme,
    toggleSidebar,
    openMobileSidebar,
    closeMobileSidebar,
    openCommandPalette,
    closeCommandPalette,
    openApprovalsInbox,
    closeApprovalsInbox,
    resetWorkspaceContext,
    refreshOpenIncidents,
    removeOpenIncident,
    requestStepUp,
    confirmSoloDirect,
    submitStepUpCode,
    cancelStepUp,
  };
});
