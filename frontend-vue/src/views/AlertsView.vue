<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import {
  MUTE_DURATION,
  ackIncident,
  applyCoreAlertPack,
  deleteAlertRule,
  listAlertRules,
  listIncidents,
  listSlos,
  muteAlertRule,
  resolveIncident,
  updateAlertRule,
  type AlertRuleDto,
  type AlertSeverity,
  type IncidentDto,
  type IncidentStatus,
  type MuteDurationOption,
  type SloSummaryDto,
} from '@/api/alerts';
import {
  listMaintenanceWindows,
  type MaintenanceWindowDto,
} from '@/api/alertMaintenance';
import { listDeployApps, type DeployAppDto } from '@/api/deployApps';
import { CAPABILITY } from '@/api/iam';
import {
  listClusters,
  listHosts,
  type ClusterSummaryDto,
  type HostSummaryDto,
} from '@/api/hosts';
import { getWorkspaceSettings, type WorkspaceSettingsDto } from '@/api/settings';
import { useSwrQuery } from '@/composables/useSwrQuery';
import { useAuthStore } from '@/stores/authStore';
import { useAppStore } from '@/stores/appStore';
import PageHeader from '@/components/common/PageHeader.vue';
import KpiTelemetryRibbon, { type KpiRibbonItem } from '@/components/common/KpiTelemetryRibbon.vue';
import UnderlineTabs from '@/components/common/UnderlineTabs.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import IncidentsTab from '@/components/alerts/IncidentsTab.vue';
import AlertRulesTab from '@/components/alerts/AlertRulesTab.vue';
import SloTab from '@/components/alerts/SloTab.vue';
import HttpUptimeProbesPanel from '@/components/alerts/HttpUptimeProbesPanel.vue';
import IncidentDetailDrawer from '@/components/alerts/IncidentDetailDrawer.vue';
import AlertRuleModal from '@/components/alerts/AlertRuleModal.vue';
import CertExpiryRadarTab from '@/components/alerts/CertExpiryRadarTab.vue';
import MaintenanceWindowsPanel from '@/components/alerts/MaintenanceWindowsPanel.vue';
import MaintenanceWindowModal, {
  type MaintenanceTargetOption,
} from '@/components/alerts/MaintenanceWindowModal.vue';

const INCIDENT_STATE = {
  OPEN: 'open',
  ACKNOWLEDGED: 'acknowledged',
  RESOLVED: 'resolved',
} as const;

const ALERT_SEV = {
  CRITICAL: 'critical',
  WARNING: 'warning',
  INFO: 'info',
} as const;

const ALERT_TAB = {
  INCIDENTS: 'incidents',
  RULES: 'rules',
  SLO: 'slo',
  CERTS: 'certs',
} as const;
type AlertsTab = (typeof ALERT_TAB)[keyof typeof ALERT_TAB];

const LEGACY_TRIAGE_TAB = 'triage';

const ALERT_TAB_MAP: Record<string, AlertsTab> = {
  incidents: ALERT_TAB.INCIDENTS,
  triage: ALERT_TAB.INCIDENTS,
  rules: ALERT_TAB.RULES,
  maintenance: ALERT_TAB.RULES,
  slo: ALERT_TAB.SLO,
  certs: ALERT_TAB.CERTS,
};

function normalizeAlertsTab(raw: unknown): AlertsTab {
  return typeof raw === 'string' && raw in ALERT_TAB_MAP ? ALERT_TAB_MAP[raw] : ALERT_TAB.INCIDENTS;
}

function detectCompactViewport(): boolean {
  return typeof window !== 'undefined' && window.innerWidth < 1024;
}

interface AlertsBundle {
  incidents: IncidentDto[];
  incidentsCursor: string | null;
  incidentsHasMore: boolean;
  rules: AlertRuleDto[];
  rulesCursor: string | null;
  rulesHasMore: boolean;
  slos: SloSummaryDto[];
  maintenanceWindows: MaintenanceWindowDto[];
  hosts: HostSummaryDto[];
  clusters: ClusterSummaryDto[];
  deployApps: DeployAppDto[];
  workspaceSettings: WorkspaceSettingsDto | null;
}

const route = useRoute();
const router = useRouter();
const auth = useAuthStore();
const app = useAppStore();

const canReadAlerts = computed(() => auth.can(CAPABILITY.ALERTS_READ));
const canWriteAlerts = computed(() => auth.can(CAPABILITY.ALERTS_WRITE));
const canReadHosts = computed(() => auth.can(CAPABILITY.HOSTS_READ));
const canReadK8s = computed(() => auth.can(CAPABILITY.K8S_READ));
const canReadDeploy = computed(() => auth.can(CAPABILITY.DEPLOY_READ));
const canManageSettings = computed(() => auth.can(CAPABILITY.SETTINGS_MANAGE));

const activeTab = ref<AlertsTab>(normalizeAlertsTab(route.query.tab));
const certRadarRef = ref<InstanceType<typeof CertExpiryRadarTab> | null>(null);
const busyId = ref<string | null>(null);
const applyingCorePack = ref(false);
const actionError = ref<string | null>(null);
const actionNotice = ref<string | null>(null);
const search = ref('');
const statusFilter = ref<'all' | IncidentStatus>('all');
const severityFilter = ref<'all' | AlertSeverity>('all');
const mwActiveOnly = ref(false);
const mwModalOpen = ref(false);
const editingWindow = ref<MaintenanceWindowDto | null>(null);
const selectedIncidentId = ref<string | null>(
  typeof route.query.incident === 'string' && route.query.incident.trim() ? route.query.incident : null,
);
const inspectIncident = ref<IncidentDto | null>(null);
const isCompactViewport = ref(detectCompactViewport());
const ruleModalOpen = ref(false);
const editingRule = ref<AlertRuleDto | null>(null);

const alertsQuery = useSwrQuery<AlertsBundle>(
  () => (canReadAlerts.value ? `alerts:overview:${mwActiveOnly.value ? 'active' : 'all'}` : null),
  async (signal) => {
    const [incRes, ruleRes, sloRes, mwRes, hostRes, clusterRes, deployRes, settingsRes] = await Promise.all([
      listIncidents({ limit: 100 }, signal),
      listAlertRules({ limit: 100 }, signal),
      listSlos(signal),
      listMaintenanceWindows({ active_only: mwActiveOnly.value }, signal).catch(() => null),
      canReadHosts.value ? listHosts({ limit: 100 }, signal).catch(() => null) : Promise.resolve(null),
      canReadK8s.value ? listClusters(100, signal).catch(() => null) : Promise.resolve(null),
      canReadDeploy.value ? listDeployApps({ limit: 100 }, signal).catch(() => null) : Promise.resolve(null),
      canManageSettings.value ? getWorkspaceSettings(signal).catch(() => null) : Promise.resolve(null),
    ]);
    return {
      incidents: Array.isArray(incRes.data) ? incRes.data : [],
      incidentsCursor: incRes.meta.next_cursor ?? null,
      incidentsHasMore: Boolean(incRes.meta.has_more),
      rules: Array.isArray(ruleRes.data) ? ruleRes.data : [],
      rulesCursor: ruleRes.meta.next_cursor ?? null,
      rulesHasMore: Boolean(ruleRes.meta.has_more),
      slos: Array.isArray(sloRes.data) ? sloRes.data : [],
      maintenanceWindows: Array.isArray(mwRes?.data) ? mwRes.data : [],
      hosts: Array.isArray(hostRes?.data) ? hostRes.data : [],
      clusters: Array.isArray(clusterRes?.data) ? clusterRes.data : [],
      deployApps: Array.isArray(deployRes?.data) ? deployRes.data : [],
      workspaceSettings: settingsRes?.data ?? null,
    };
  },
  {
    staleTimeMs: 0,
    revalidateOnFocus: true,
  },
);

const incidents = computed<IncidentDto[]>(() => alertsQuery.data.value?.incidents ?? []);
const incidentsCursor = computed<string | null>(() => alertsQuery.data.value?.incidentsCursor ?? null);
const incidentsHasMore = computed<boolean>(() => alertsQuery.data.value?.incidentsHasMore ?? false);
const rules = computed<AlertRuleDto[]>(() => alertsQuery.data.value?.rules ?? []);
const rulesCursor = computed<string | null>(() => alertsQuery.data.value?.rulesCursor ?? null);
const rulesHasMore = computed<boolean>(() => alertsQuery.data.value?.rulesHasMore ?? false);
const slos = computed<SloSummaryDto[]>(() => alertsQuery.data.value?.slos ?? []);
const maintenanceWindows = computed<MaintenanceWindowDto[]>(
  () => alertsQuery.data.value?.maintenanceWindows ?? [],
);
const hosts = computed<HostSummaryDto[]>(() => alertsQuery.data.value?.hosts ?? []);
const clusters = computed<ClusterSummaryDto[]>(() => alertsQuery.data.value?.clusters ?? []);
const deployApps = computed<DeployAppDto[]>(() => alertsQuery.data.value?.deployApps ?? []);
const workspaceSettings = computed<WorkspaceSettingsDto | null>(
  () => alertsQuery.data.value?.workspaceSettings ?? null,
);
const initialLoading = computed<boolean>(
  () => alertsQuery.isLoading.value && alertsQuery.data.value === undefined,
);
const isValidating = computed<boolean>(() => alertsQuery.isValidating.value);
const isBackgroundRefreshing = computed<boolean>(
  () => isValidating.value && alertsQuery.data.value !== undefined,
);
const errorMessage = computed<string | null>(
  () => actionError.value ?? alertsQuery.error.value?.message ?? null,
);

watch(
  incidents,
  (nextIncidents) => {
    app.alertCount = nextIncidents.filter((i) => i.status === INCIDENT_STATE.OPEN).length;
  },
  { immediate: true },
);

watch(
  () => auth.workspaceId,
  (nextWs, prevWs) => {
    if (!nextWs || nextWs === prevWs) return;
    busyId.value = null;
    applyingCorePack.value = false;
    actionError.value = null;
    actionNotice.value = null;
    inspectIncident.value = null;
    ruleModalOpen.value = false;
    editingRule.value = null;
    mwModalOpen.value = false;
    editingWindow.value = null;
  },
);

function handleResize(): void {
  const compact = detectCompactViewport();
  isCompactViewport.value = compact;
  if (!compact) {
    inspectIncident.value = null;
  }
}

watch(
  () => route.query.tab,
  (q) => {
    const normalized = normalizeAlertsTab(q);
    activeTab.value = normalized;
    if (q === LEGACY_TRIAGE_TAB) {
      const nextQuery: Record<string, string> = {};
      for (const [k, v] of Object.entries(route.query)) {
        if (typeof v === 'string') nextQuery[k] = v;
      }
      nextQuery.tab = ALERT_TAB.INCIDENTS;
      void router.replace({ query: nextQuery });
    }
  },
  { immediate: true },
);

watch(
  () => route.query.incident,
  (q) => {
    if (typeof q === 'string' && q.trim()) {
      selectedIncidentId.value = q;
    }
  },
);

const hostNames = computed(() => {
  const m = new Map<string, string>();
  for (const h of hosts.value) m.set(h.id, h.hostname);
  return m;
});

const maintenanceTargetLabels = computed(() => {
  const m = new Map<string, string>();
  for (const h of hosts.value) m.set(h.id, h.hostname);
  for (const c of clusters.value) m.set(c.id, c.name);
  for (const d of deployApps.value) m.set(d.id, d.slug);
  return m;
});

const nodeTargetOptions = computed<MaintenanceTargetOption[]>(() =>
  hosts.value.map((h) => ({ id: h.id, label: h.hostname })),
);
const clusterTargetOptions = computed<MaintenanceTargetOption[]>(() =>
  clusters.value.map((c) => ({ id: c.id, label: c.name })),
);
const deployAppTargetOptions = computed<MaintenanceTargetOption[]>(() =>
  deployApps.value.map((d) => ({ id: d.id, label: d.slug })),
);

const openCount = computed(() => incidents.value.filter((i) => i.status === INCIDENT_STATE.OPEN).length);
const acknowledgedCount = computed(
  () => incidents.value.filter((i) => i.status === INCIDENT_STATE.ACKNOWLEDGED).length,
);
const criticalActiveCount = computed(
  () =>
    incidents.value.filter(
      (i) => i.severity === ALERT_SEV.CRITICAL && i.status !== INCIDENT_STATE.RESOLVED,
    ).length,
);

const configuredChannelsCount = computed(() => {
  const kinds = new Set<string>();
  if (workspaceSettings.value?.webhook_url) kinds.add('webhook');
  if (workspaceSettings.value?.telegram_chat_id) kinds.add('telegram');
  if (workspaceSettings.value?.slack_webhook_url_masked) {
    kinds.add('slack');
  }
  if (workspaceSettings.value?.discord_webhook_url_masked) {
    kinds.add('discord');
  }
  if (workspaceSettings.value?.pagerduty_routing_key_masked) {
    kinds.add('pagerduty');
  }
  if (workspaceSettings.value?.smtp_host && workspaceSettings.value?.smtp_from_email) {
    kinds.add('email');
  }
  for (const r of rules.value) {
    for (const ch of r.notify_channels ?? []) {
      kinds.add(typeof ch === 'string' ? ch : ch.kind);
    }
  }
  return kinds.size;
});

const summaryItems = computed<KpiRibbonItem[]>(() => {
  const enabledRules = rules.value.filter((r) => r.enabled).length;
  const totalRules = rules.value.length;
  const disabledRules = totalRules - enabledRules;
  const chCount = configuredChannelsCount.value;
  return [
    {
      key: 'open',
      label: 'Open Incidents',
      value: openCount.value,
      tone: openCount.value > 0 ? 'danger' : 'success',
      icon: 'alert-triangle',
      ...(incidents.value.length > 0
        ? { subtitle: `${acknowledgedCount.value} acknowledged · ${incidents.value.length} total` }
        : {}),
    },
    {
      key: 'critical',
      label: 'Critical Alerts',
      value: criticalActiveCount.value,
      tone: criticalActiveCount.value > 0 ? 'danger' : 'neutral',
      icon: 'bell',
      ...(criticalActiveCount.value > 0
        ? { subtitle: `${criticalActiveCount.value} active critical` }
        : {}),
    },
    {
      key: 'rules',
      label: 'Active Rules',
      value: `${enabledRules} / ${totalRules}`,
      tone: enabledRules > 0 ? 'success' : 'neutral',
      icon: 'shield',
      ...(disabledRules > 0 ? { subtitle: `${disabledRules} disabled` } : {}),
    },
    {
      key: 'channels',
      label: 'Notification Channels',
      value: `${chCount} Configured`,
      tone: chCount > 0 ? 'success' : 'warning',
      icon: 'activity',
      to: canManageSettings.value ? '/settings?tab=channels' : undefined,
    },
  ];
});

const tabs = computed(() => [
  { id: ALERT_TAB.INCIDENTS, label: 'Incidents', count: incidents.value.length },
  { id: ALERT_TAB.RULES, label: 'Alert Rules', count: rules.value.length },
  { id: ALERT_TAB.SLO, label: 'SLOs & Uptime' },
  { id: ALERT_TAB.CERTS, label: 'Certificate Radar' },
]);

const effectiveSloWindowDays = computed<number | null>(() => {
  const fromSlo = slos.value.find(
    (s) => typeof s.window_days === 'number' && s.window_days > 0,
  )?.window_days;
  if (fromSlo) return fromSlo;
  const fromSettings = workspaceSettings.value?.slo_window_days;
  return typeof fromSettings === 'number' && fromSettings > 0 ? fromSettings : null;
});

function emptyAlertsBundle(): AlertsBundle {
  return {
    incidents: [],
    incidentsCursor: null,
    incidentsHasMore: false,
    rules: [],
    rulesCursor: null,
    rulesHasMore: false,
    slos: [],
    maintenanceWindows: [],
    hosts: [],
    clusters: [],
    deployApps: [],
    workspaceSettings: null,
  };
}

async function loadAll(): Promise<void> {
  actionError.value = null;
  await alertsQuery.refresh();
}

async function loadMoreIncidents(): Promise<void> {
  if (!incidentsCursor.value) return;
  const wsAtStart = auth.workspaceId;
  try {
    const res = await listIncidents({ cursor: incidentsCursor.value, limit: 100 });
    if (auth.workspaceId !== wsAtStart) return;
    await alertsQuery.mutate((prev) => {
      const base = prev ?? emptyAlertsBundle();
      return {
        ...base,
        incidents: [...base.incidents, ...(res.data ?? [])],
        incidentsCursor: res.meta.next_cursor ?? null,
        incidentsHasMore: Boolean(res.meta.has_more),
      };
    });
  } catch (err) {
    if (auth.workspaceId !== wsAtStart) return;
    actionError.value = err instanceof Error ? err.message : 'Failed to load more incidents.';
  }
}

async function loadMoreRules(): Promise<void> {
  if (!rulesCursor.value) return;
  const wsAtStart = auth.workspaceId;
  try {
    const res = await listAlertRules({ cursor: rulesCursor.value, limit: 100 });
    if (auth.workspaceId !== wsAtStart) return;
    await alertsQuery.mutate((prev) => {
      const base = prev ?? emptyAlertsBundle();
      return {
        ...base,
        rules: [...base.rules, ...(res.data ?? [])],
        rulesCursor: res.meta.next_cursor ?? null,
        rulesHasMore: Boolean(res.meta.has_more),
      };
    });
  } catch (err) {
    if (auth.workspaceId !== wsAtStart) return;
    actionError.value = err instanceof Error ? err.message : 'Failed to load more rules.';
  }
}

async function handleAck(inc: IncidentDto): Promise<void> {
  if (inc.status !== INCIDENT_STATE.OPEN || busyId.value === inc.id) return;
  const wsAtStart = auth.workspaceId;
  busyId.value = inc.id;
  actionError.value = null;
  try {
    const res = await ackIncident(inc.id);
    if (auth.workspaceId !== wsAtStart) return;
    await alertsQuery.mutate((prev) => {
      const base = prev ?? emptyAlertsBundle();
      return {
        ...base,
        incidents: base.incidents.map((i) => (i.id === inc.id ? res.data : i)),
      };
    });
    if (inspectIncident.value?.id === inc.id) inspectIncident.value = res.data;
    actionNotice.value = `Acknowledged "${inc.title}".`;
  } catch (err) {
    if (auth.workspaceId !== wsAtStart) return;
    actionError.value = err instanceof Error ? err.message : 'Failed to acknowledge incident.';
  } finally {
    if (auth.workspaceId === wsAtStart && busyId.value === inc.id) busyId.value = null;
  }
}

async function handleResolve(inc: IncidentDto): Promise<void> {
  if (inc.status === INCIDENT_STATE.RESOLVED || busyId.value === inc.id) return;
  const wsAtStart = auth.workspaceId;
  busyId.value = inc.id;
  actionError.value = null;
  try {
    const res = await resolveIncident(inc.id);
    if (auth.workspaceId !== wsAtStart) return;
    await alertsQuery.mutate((prev) => {
      const base = prev ?? emptyAlertsBundle();
      return {
        ...base,
        incidents: base.incidents.map((i) => (i.id === inc.id ? res.data : i)),
      };
    });
    if (inspectIncident.value?.id === inc.id) inspectIncident.value = res.data;
    actionNotice.value = `Resolved "${inc.title}".`;
  } catch (err) {
    if (auth.workspaceId !== wsAtStart) return;
    actionError.value = err instanceof Error ? err.message : 'Failed to resolve incident.';
  } finally {
    if (auth.workspaceId === wsAtStart && busyId.value === inc.id) busyId.value = null;
  }
}

function handleSelectIncident(inc: IncidentDto): void {
  selectedIncidentId.value = inc.id;
  if (activeTab.value === ALERT_TAB.INCIDENTS && route.query.incident !== inc.id) {
    void router.replace({
      query: { ...route.query, tab: ALERT_TAB.INCIDENTS, incident: inc.id },
    });
  }
  const compact = detectCompactViewport();
  isCompactViewport.value = compact;
  if (compact) {
    inspectIncident.value = inc;
  }
}

function handleInspectIncident(inc: IncidentDto): void {
  selectedIncidentId.value = inc.id;
  const compact = detectCompactViewport();
  isCompactViewport.value = compact;
  if (!compact) {
    inspectIncident.value = null;
    return;
  }
  inspectIncident.value = inc;
}

async function handleToggleRuleEnabled(rule: AlertRuleDto): Promise<void> {
  const wsAtStart = auth.workspaceId;
  busyId.value = rule.id;
  actionError.value = null;
  try {
    const res = await updateAlertRule(rule.id, { enabled: !rule.enabled });
    if (auth.workspaceId !== wsAtStart) return;
    await alertsQuery.mutate((prev) => {
      const base = prev ?? emptyAlertsBundle();
      return {
        ...base,
        rules: base.rules.map((r) => (r.id === rule.id ? res.data : r)),
      };
    });
  } catch (err) {
    if (auth.workspaceId !== wsAtStart) return;
    actionError.value = err instanceof Error ? err.message : 'Failed to update rule state.';
  } finally {
    if (auth.workspaceId === wsAtStart && busyId.value === rule.id) busyId.value = null;
  }
}

async function handleMuteRule(rule: AlertRuleDto, duration: MuteDurationOption): Promise<void> {
  const wsAtStart = auth.workspaceId;
  busyId.value = rule.id;
  actionError.value = null;
  try {
    const res = await muteAlertRule(rule.id, duration);
    if (auth.workspaceId !== wsAtStart) return;
    await alertsQuery.mutate((prev) => {
      const base = prev ?? emptyAlertsBundle();
      return {
        ...base,
        rules: base.rules.map((r) => (r.id === rule.id ? res.data : r)),
      };
    });
    actionNotice.value =
      duration === MUTE_DURATION.UNMUTE
        ? `Unmuted "${rule.name}".`
        : `Muted "${rule.name}" for ${duration}.`;
  } catch (err) {
    if (auth.workspaceId !== wsAtStart) return;
    actionError.value = err instanceof Error ? err.message : 'Failed to update rule mute window.';
  } finally {
    if (auth.workspaceId === wsAtStart && busyId.value === rule.id) busyId.value = null;
  }
}

async function handleToggleSilence(rule: AlertRuleDto): Promise<void> {
  const muted = Boolean(rule.silenced_until && Date.parse(rule.silenced_until) > Date.now());
  await handleMuteRule(rule, muted ? MUTE_DURATION.UNMUTE : MUTE_DURATION.H1);
}

async function handleDeleteRule(rule: AlertRuleDto): Promise<void> {
  const wsAtStart = auth.workspaceId;
  busyId.value = rule.id;
  actionError.value = null;
  try {
    await deleteAlertRule(rule.id);
    if (auth.workspaceId !== wsAtStart) return;
    await alertsQuery.mutate((prev) => {
      const base = prev ?? emptyAlertsBundle();
      return {
        ...base,
        rules: base.rules.filter((r) => r.id !== rule.id),
      };
    });
    actionNotice.value = `Deleted rule "${rule.name}".`;
  } catch (err) {
    if (auth.workspaceId !== wsAtStart) return;
    actionError.value = err instanceof Error ? err.message : 'Failed to delete rule.';
  } finally {
    if (auth.workspaceId === wsAtStart && busyId.value === rule.id) busyId.value = null;
  }
}

function openCreateRule(): void {
  editingRule.value = null;
  ruleModalOpen.value = true;
}

async function handleApplyCoreAlertPack(): Promise<void> {
  if (!canWriteAlerts.value || applyingCorePack.value) return;
  const wsAtStart = auth.workspaceId;
  applyingCorePack.value = true;
  actionError.value = null;
  try {
    const res = await applyCoreAlertPack();
    if (auth.workspaceId !== wsAtStart) return;
    const created = res.data?.created_count ?? 0;
    const skipped = res.data?.skipped_count ?? 0;
    actionNotice.value =
      created > 0
        ? `Activated ${created} core fleet alert ${created === 1 ? 'rule' : 'rules'}${skipped > 0 ? ` (${skipped} already active)` : ''}.`
        : `All ${skipped} core fleet alert rules are already active.`;
    await loadAll();
  } catch (err) {
    if (auth.workspaceId !== wsAtStart) return;
    actionError.value =
      err instanceof Error ? err.message : 'Failed to activate Core Fleet Alert Pack.';
  } finally {
    if (auth.workspaceId === wsAtStart) applyingCorePack.value = false;
  }
}

function openEditRule(rule: AlertRuleDto): void {
  editingRule.value = rule;
  ruleModalOpen.value = true;
}

function openCreateWindow(): void {
  if (!canWriteAlerts.value) return;
  editingWindow.value = null;
  mwModalOpen.value = true;
}

function openEditWindow(win: MaintenanceWindowDto): void {
  if (!canWriteAlerts.value) return;
  editingWindow.value = win;
  mwModalOpen.value = true;
}

function handleWindowSaved(win: MaintenanceWindowDto): void {
  actionNotice.value = `Saved maintenance window "${win.name}".`;
  void loadAll();
}

function handleWindowCancelled(): void {
  actionNotice.value = 'Maintenance window cancelled.';
  void loadAll();
}

onMounted(() => {
  handleResize();
  if (typeof window !== 'undefined') {
    window.addEventListener('resize', handleResize);
  }
});

onUnmounted(() => {
  if (typeof window !== 'undefined') {
    window.removeEventListener('resize', handleResize);
  }
});
</script>

<template>
  <div class="view-container">
    <PageHeader title="Alerts & SLOs">
      <template #actions>
        <button
          v-if="canWriteAlerts && activeTab === ALERT_TAB.RULES"
          type="button"
          class="btn btn-secondary btn-sm"
          data-testid="activate-core-alert-pack-btn"
          :disabled="applyingCorePack"
          @click="handleApplyCoreAlertPack"
        >
          <span v-if="applyingCorePack" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="zap" :size="14" />
          <span>Activate Core Fleet Alert Pack</span>
        </button>
        <button
          v-if="canWriteAlerts && activeTab === ALERT_TAB.RULES"
          type="button"
          class="btn btn-primary btn-sm"
          @click="openCreateRule"
        >
          <BaseIcon name="plus" :size="14" /><span>Create Rule</span>
        </button>
        <span
          v-if="activeTab !== ALERT_TAB.CERTS && isBackgroundRefreshing"
          class="swr-sync-pill"
          role="status"
          aria-live="polite"
          data-testid="alerts-swr-syncing-pill"
        >
          <span class="spinner" aria-hidden="true" />
          <span>Syncing…</span>
        </span>
        <button
          type="button"
          class="btn btn-secondary btn-sm"
          :disabled="isValidating && activeTab !== ALERT_TAB.CERTS"
          @click="activeTab === ALERT_TAB.CERTS ? certRadarRef?.loadRadar() : loadAll()"
        >
          <span v-if="isValidating && activeTab !== ALERT_TAB.CERTS" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="refresh" :size="14" />
          <span>Refresh</span>
        </button>
      </template>
    </PageHeader>

    <UnderlineTabs v-model="activeTab" :tabs="tabs" query-param="tab" sync-url />

    <div v-if="actionNotice" class="notice-banner" role="status">
      <span>{{ actionNotice }}</span>
      <button type="button" class="btn btn-ghost btn-xs" @click="actionNotice = null">Dismiss</button>
    </div>

    <div v-if="errorMessage && activeTab !== ALERT_TAB.CERTS" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" />
      <span class="err-copy">{{ errorMessage }}</span>
      <button type="button" class="btn btn-secondary btn-xs" @click="loadAll">Retry</button>
    </div>

    <KpiTelemetryRibbon v-if="activeTab !== ALERT_TAB.CERTS" :items="summaryItems" />

    <IncidentsTab
      v-if="activeTab === ALERT_TAB.INCIDENTS"
      :incidents="incidents"
      :host-names="hostNames"
      :loading="initialLoading"
      :error="errorMessage"
      :has-more="incidentsHasMore"
      :busy-id="busyId"
      :is-operator-or-higher="canWriteAlerts"
      :search="search"
      :status-filter="statusFilter"
      :severity-filter="severityFilter"
      :selected-id="selectedIncidentId"
      :rules-count="rules.length"
      @update:search="search = $event"
      @update:status-filter="statusFilter = $event"
      @update:severity-filter="severityFilter = $event"
      @select="handleSelectIncident"
      @ack="handleAck"
      @resolve="handleResolve"
      @inspect="handleInspectIncident"
      @create-rule="openCreateRule"
      @retry="loadAll"
      @load-more="loadMoreIncidents"
    />

    <div v-else-if="activeTab === ALERT_TAB.RULES" class="slo-uptime-stack">
      <AlertRulesTab
        :rules="rules"
        :loading="initialLoading"
        :error="errorMessage"
        :has-more="rulesHasMore"
        :busy-id="busyId"
        :is-operator-or-higher="canWriteAlerts"
        :search="search"
        :severity-filter="severityFilter"
        @update:search="search = $event"
        @update:severity-filter="severityFilter = $event"
        @toggle-enabled="handleToggleRuleEnabled"
        @toggle-silence="handleToggleSilence"
        @mute="handleMuteRule"
        @edit="openEditRule"
        @delete="handleDeleteRule"
        @create="openCreateRule"
        @retry="loadAll"
        @load-more="loadMoreRules"
      />
      <MaintenanceWindowsPanel
        :windows="maintenanceWindows"
        :loading="initialLoading"
        :error="errorMessage"
        :can-write="canWriteAlerts"
        :active-only="mwActiveOnly"
        :target-labels="maintenanceTargetLabels"
        @update:active-only="mwActiveOnly = $event"
        @create="openCreateWindow"
        @edit="openEditWindow"
        @cancelled="handleWindowCancelled"
        @retry="loadAll"
      />
    </div>

    <div v-else-if="activeTab === ALERT_TAB.SLO" class="slo-uptime-stack">
      <SloTab
        :slos="slos"
        :window-days="effectiveSloWindowDays"
        :loading="initialLoading"
        :error="errorMessage"
        @retry="loadAll"
      />
      <HttpUptimeProbesPanel :is-operator-or-higher="canWriteAlerts" />
    </div>

    <CertExpiryRadarTab
      v-else
      ref="certRadarRef"
      :is-operator-or-higher="canWriteAlerts"
      :workspace-id="auth.workspaceId"
    />

    <IncidentDetailDrawer
      :open="isCompactViewport && Boolean(inspectIncident)"
      :incident="inspectIncident"
      :node-name="inspectIncident?.node_id ? hostNames.get(inspectIncident.node_id) : undefined"
      :is-operator-or-higher="canWriteAlerts"
      :busy="Boolean(inspectIncident && busyId === inspectIncident.id)"
      @close="inspectIncident = null"
      @ack="handleAck"
      @resolve="handleResolve"
    />

    <AlertRuleModal
      :open="ruleModalOpen"
      :rule="editingRule"
      :hosts="hosts"
      @close="ruleModalOpen = false"
      @saved="loadAll"
    />

    <MaintenanceWindowModal
      :open="mwModalOpen"
      :window-item="editingWindow"
      :nodes="nodeTargetOptions"
      :clusters="clusterTargetOptions"
      :deploy-apps="deployAppTargetOptions"
      @close="mwModalOpen = false"
      @saved="handleWindowSaved"
    />
  </div>
</template>

<style scoped>
.notice-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 12px 16px;
  border-radius: var(--rounded-lg);
  background-color: var(--color-status-online-bg);
  border: 1px solid var(--color-border-subtle);
  box-shadow: var(--shadow-card-specular);
  font-size: var(--text-caption);
}
.err-copy { flex: 1; }
.slo-uptime-stack { display: flex; flex-direction: column; gap: 16px; min-width: 0; }
</style>
