<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import {
  MUTE_DURATION,
  ackIncident,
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
import { listHosts, type HostSummaryDto } from '@/api/hosts';
import { getWorkspaceSettings, type WorkspaceSettingsDto } from '@/api/settings';
import { useAuthStore } from '@/stores/authStore';
import { useAppStore } from '@/stores/appStore';
import PageHeader from '@/components/common/PageHeader.vue';
import CompactSummaryStrip, { type SummaryStripItem } from '@/components/common/CompactSummaryStrip.vue';
import UnderlineTabs from '@/components/common/UnderlineTabs.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import IncidentsTab from '@/components/alerts/IncidentsTab.vue';
import AlertRulesTab from '@/components/alerts/AlertRulesTab.vue';
import SloTab from '@/components/alerts/SloTab.vue';
import HttpUptimeProbesPanel from '@/components/alerts/HttpUptimeProbesPanel.vue';
import IncidentDetailDrawer from '@/components/alerts/IncidentDetailDrawer.vue';
import AlertRuleModal from '@/components/alerts/AlertRuleModal.vue';
import CertExpiryRadarTab from '@/components/alerts/CertExpiryRadarTab.vue';
import { computeRatioPct, isAbortError } from '@/utils/format';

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
  slo: ALERT_TAB.SLO,
  certs: ALERT_TAB.CERTS,
};

function normalizeAlertsTab(raw: unknown): AlertsTab {
  return typeof raw === 'string' && raw in ALERT_TAB_MAP ? ALERT_TAB_MAP[raw] : ALERT_TAB.INCIDENTS;
}

function detectCompactViewport(): boolean {
  return typeof window !== 'undefined' && window.innerWidth < 1024;
}

const route = useRoute();
const router = useRouter();
const auth = useAuthStore();
const app = useAppStore();

const activeTab = ref<AlertsTab>(normalizeAlertsTab(route.query.tab));
const certRadarRef = ref<InstanceType<typeof CertExpiryRadarTab> | null>(null);
const incidents = ref<IncidentDto[]>([]);
const incidentsCursor = ref<string | null>(null);
const incidentsHasMore = ref(false);
const rules = ref<AlertRuleDto[]>([]);
const rulesCursor = ref<string | null>(null);
const rulesHasMore = ref(false);
const slos = ref<SloSummaryDto[]>([]);
const hosts = ref<HostSummaryDto[]>([]);
const workspaceSettings = ref<WorkspaceSettingsDto | null>(null);

const loading = ref(true);
const busyId = ref<string | null>(null);
const errorMessage = ref<string | null>(null);
const actionNotice = ref<string | null>(null);
const search = ref('');
const statusFilter = ref<'all' | IncidentStatus>('all');
const severityFilter = ref<'all' | AlertSeverity>('all');
const selectedIncidentId = ref<string | null>(
  typeof route.query.incident === 'string' && route.query.incident.trim() ? route.query.incident : null,
);
const inspectIncident = ref<IncidentDto | null>(null);
const isCompactViewport = ref(detectCompactViewport());
const ruleModalOpen = ref(false);
const editingRule = ref<AlertRuleDto | null>(null);

let controller: AbortController | null = null;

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

const summaryItems = computed<SummaryStripItem[]>(() => {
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
      ratioTone: 'sky',
      ...(totalRules > 0 ? { ratio: computeRatioPct(enabledRules, totalRules) } : {}),
    },
    {
      key: 'channels',
      label: 'Notification Channels',
      value: `${chCount} Configured`,
      tone: chCount > 0 ? 'success' : 'warning',
      icon: 'activity',
      to: auth.isAdmin ? '/settings?tab=channels' : undefined,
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

async function loadAll(): Promise<void> {
  controller?.abort();
  controller = new AbortController();
  loading.value = true;
  errorMessage.value = null;
  try {
    const [incRes, ruleRes, sloRes, hostRes, settingsRes] = await Promise.all([
      listIncidents({ limit: 100 }, controller.signal),
      listAlertRules({ limit: 100 }, controller.signal),
      listSlos(controller.signal),
      listHosts({ limit: 100 }, controller.signal).catch(() => null),
      auth.isAdmin ? getWorkspaceSettings(controller.signal).catch(() => null) : Promise.resolve(null),
    ]);
    incidents.value = Array.isArray(incRes.data) ? incRes.data : [];
    incidentsCursor.value = incRes.meta.next_cursor ?? null;
    incidentsHasMore.value = Boolean(incRes.meta.has_more);
    rules.value = Array.isArray(ruleRes.data) ? ruleRes.data : [];
    rulesCursor.value = ruleRes.meta.next_cursor ?? null;
    rulesHasMore.value = Boolean(ruleRes.meta.has_more);
    slos.value = Array.isArray(sloRes.data) ? sloRes.data : [];
    if (hostRes?.data) hosts.value = hostRes.data;
    workspaceSettings.value = settingsRes?.data ?? null;
    app.alertCount = incidents.value.filter((i) => i.status === 'open').length;
  } catch (err) {
    if (isAbortError(err)) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to load alerts & SLOs.';
  } finally {
    loading.value = false;
  }
}

async function loadMoreIncidents(): Promise<void> {
  if (!incidentsCursor.value) return;
  try {
    const res = await listIncidents({ cursor: incidentsCursor.value, limit: 100 });
    incidents.value = [...incidents.value, ...(res.data ?? [])];
    incidentsCursor.value = res.meta.next_cursor ?? null;
    incidentsHasMore.value = Boolean(res.meta.has_more);
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to load more incidents.';
  }
}

async function loadMoreRules(): Promise<void> {
  if (!rulesCursor.value) return;
  try {
    const res = await listAlertRules({ cursor: rulesCursor.value, limit: 100 });
    rules.value = [...rules.value, ...(res.data ?? [])];
    rulesCursor.value = res.meta.next_cursor ?? null;
    rulesHasMore.value = Boolean(res.meta.has_more);
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to load more rules.';
  }
}

async function handleAck(inc: IncidentDto): Promise<void> {
  if (inc.status !== 'open' || busyId.value === inc.id) return;
  busyId.value = inc.id;
  errorMessage.value = null;
  try {
    const res = await ackIncident(inc.id);
    incidents.value = incidents.value.map((i) => (i.id === inc.id ? res.data : i));
    if (inspectIncident.value?.id === inc.id) inspectIncident.value = res.data;
    app.alertCount = incidents.value.filter((i) => i.status === 'open').length;
    actionNotice.value = `Acknowledged "${inc.title}".`;
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to acknowledge incident.';
  } finally {
    busyId.value = null;
  }
}

async function handleResolve(inc: IncidentDto): Promise<void> {
  if (inc.status === 'resolved' || busyId.value === inc.id) return;
  busyId.value = inc.id;
  errorMessage.value = null;
  try {
    const res = await resolveIncident(inc.id);
    incidents.value = incidents.value.map((i) => (i.id === inc.id ? res.data : i));
    if (inspectIncident.value?.id === inc.id) inspectIncident.value = res.data;
    app.alertCount = incidents.value.filter((i) => i.status === 'open').length;
    actionNotice.value = `Resolved "${inc.title}".`;
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to resolve incident.';
  } finally {
    busyId.value = null;
  }
}

function handleSelectIncident(inc: IncidentDto): void {
  selectedIncidentId.value = inc.id;
  if (activeTab.value === 'incidents' && route.query.incident !== inc.id) {
    void router.replace({
      query: { ...route.query, tab: 'incidents', incident: inc.id },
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
  busyId.value = rule.id;
  errorMessage.value = null;
  try {
    const res = await updateAlertRule(rule.id, { enabled: !rule.enabled });
    rules.value = rules.value.map((r) => (r.id === rule.id ? res.data : r));
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to update rule state.';
  } finally {
    busyId.value = null;
  }
}

async function handleMuteRule(rule: AlertRuleDto, duration: MuteDurationOption): Promise<void> {
  busyId.value = rule.id;
  errorMessage.value = null;
  try {
    const res = await muteAlertRule(rule.id, duration);
    rules.value = rules.value.map((r) => (r.id === rule.id ? res.data : r));
    actionNotice.value =
      duration === MUTE_DURATION.UNMUTE
        ? `Unmuted "${rule.name}".`
        : `Muted "${rule.name}" for ${duration}.`;
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to update rule mute window.';
  } finally {
    busyId.value = null;
  }
}

async function handleToggleSilence(rule: AlertRuleDto): Promise<void> {
  const muted = Boolean(rule.silenced_until && Date.parse(rule.silenced_until) > Date.now());
  await handleMuteRule(rule, muted ? MUTE_DURATION.UNMUTE : MUTE_DURATION.H1);
}

async function handleDeleteRule(rule: AlertRuleDto): Promise<void> {
  busyId.value = rule.id;
  errorMessage.value = null;
  try {
    await deleteAlertRule(rule.id);
    rules.value = rules.value.filter((r) => r.id !== rule.id);
    actionNotice.value = `Deleted rule "${rule.name}".`;
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to delete rule.';
  } finally {
    busyId.value = null;
  }
}

function openCreateRule(): void {
  editingRule.value = null;
  ruleModalOpen.value = true;
}

function openEditRule(rule: AlertRuleDto): void {
  editingRule.value = rule;
  ruleModalOpen.value = true;
}

onMounted(() => {
  handleResize();
  if (typeof window !== 'undefined') {
    window.addEventListener('resize', handleResize);
  }
  void loadAll();
});

onUnmounted(() => {
  controller?.abort();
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
          v-if="auth.isOperatorOrHigher && activeTab === ALERT_TAB.RULES"
          type="button"
          class="btn btn-primary btn-sm"
          @click="openCreateRule"
        >
          <BaseIcon name="plus" :size="14" /><span>Create Rule</span>
        </button>
        <button
          type="button"
          class="btn btn-secondary btn-sm"
          :disabled="loading && activeTab !== ALERT_TAB.CERTS"
          @click="activeTab === ALERT_TAB.CERTS ? certRadarRef?.loadRadar() : loadAll()"
        >
          <span v-if="loading && activeTab !== ALERT_TAB.CERTS" class="spinner" aria-hidden="true" />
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

    <CompactSummaryStrip v-if="activeTab !== ALERT_TAB.CERTS" :items="summaryItems" />

    <IncidentsTab
      v-if="activeTab === ALERT_TAB.INCIDENTS"
      :incidents="incidents"
      :host-names="hostNames"
      :loading="loading"
      :error="errorMessage"
      :has-more="incidentsHasMore"
      :busy-id="busyId"
      :is-operator-or-higher="auth.isOperatorOrHigher"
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

    <AlertRulesTab
      v-else-if="activeTab === ALERT_TAB.RULES"
      :rules="rules"
      :loading="loading"
      :error="errorMessage"
      :has-more="rulesHasMore"
      :busy-id="busyId"
      :is-operator-or-higher="auth.isOperatorOrHigher"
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

    <div v-else-if="activeTab === ALERT_TAB.SLO" class="slo-uptime-stack">
      <SloTab
        :slos="slos"
        :window-days="effectiveSloWindowDays"
        :loading="loading"
        :error="errorMessage"
        @retry="loadAll"
      />
      <HttpUptimeProbesPanel :is-operator-or-higher="auth.isOperatorOrHigher" />
    </div>

    <CertExpiryRadarTab
      v-else
      ref="certRadarRef"
      :is-operator-or-higher="auth.isOperatorOrHigher"
      :workspace-id="auth.workspaceId"
    />

    <IncidentDetailDrawer
      :open="isCompactViewport && Boolean(inspectIncident)"
      :incident="inspectIncident"
      :node-name="inspectIncident?.node_id ? hostNames.get(inspectIncident.node_id) : undefined"
      :is-operator-or-higher="auth.isOperatorOrHigher"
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
