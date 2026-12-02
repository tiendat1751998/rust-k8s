<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import {
  ackIncident,
  deleteAlertRule,
  listAlertRules,
  listIncidents,
  listSlos,
  resolveIncident,
  updateAlertRule,
  type AlertRuleDto,
  type AlertSeverity,
  type IncidentDto,
  type IncidentStatus,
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
import IncidentDetailDrawer from '@/components/alerts/IncidentDetailDrawer.vue';
import AlertRuleModal from '@/components/alerts/AlertRuleModal.vue';
import CertExpiryRadarTab from '@/components/alerts/CertExpiryRadarTab.vue';
import { isAbortError } from '@/utils/format';

type AlertsWorkbench = 'triage' | 'certs';
type AlertsTab = 'incidents' | 'rules' | 'slo';

function resolveWorkbench(raw: unknown): AlertsWorkbench {
  return raw === 'certs' ? 'certs' : 'triage';
}

function detectCompactViewport(): boolean {
  return typeof window !== 'undefined' && window.innerWidth < 1024;
}

const route = useRoute();
const router = useRouter();
const auth = useAuthStore();
const app = useAppStore();

const workbench = ref<AlertsWorkbench>(resolveWorkbench(route.query.tab));
const activeTab = ref<AlertsTab>(
  route.query.tab === 'rules' || route.query.tab === 'slo' ? route.query.tab : 'incidents',
);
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
    workbench.value = resolveWorkbench(q);
    if (q === 'incidents' || q === 'rules' || q === 'slo') {
      activeTab.value = q;
    } else if (q === 'triage') {
      activeTab.value = 'incidents';
    }
  },
);

async function selectWorkbench(next: AlertsWorkbench): Promise<void> {
  workbench.value = next;
  const targetTab = next === 'certs' ? 'certs' : 'triage';
  if (route.query.tab !== targetTab) {
    const nextQuery: Record<string, string> = {};
    for (const [k, v] of Object.entries(route.query)) {
      if (typeof v === 'string' && k !== 'incident') nextQuery[k] = v;
    }
    nextQuery.tab = targetTab;
    await router.replace({ query: nextQuery });
  }
}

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

const openCount = computed(() => incidents.value.filter((i) => i.status === 'open').length);
const criticalActiveCount = computed(
  () => incidents.value.filter((i) => i.severity === 'critical' && i.status !== 'resolved').length,
);

const configuredChannelsCount = computed(() => {
  const kinds = new Set<string>();
  if (workspaceSettings.value?.webhook_url) kinds.add('webhook');
  if (workspaceSettings.value?.telegram_chat_id) kinds.add('telegram');
  for (const r of rules.value) {
    for (const ch of r.notify_channels ?? []) {
      kinds.add(typeof ch === 'string' ? ch : ch.kind);
    }
  }
  return kinds.size;
});

const summaryItems = computed<SummaryStripItem[]>(() => [
  { key: 'open', label: 'Open Incidents', value: openCount.value, tone: openCount.value > 0 ? 'danger' : 'success' },
  {
    key: 'critical',
    label: 'Critical Alerts',
    value: criticalActiveCount.value,
    tone: criticalActiveCount.value > 0 ? 'danger' : 'neutral',
  },
  {
    key: 'rules',
    label: 'Active Rules',
    value: `${rules.value.filter((r) => r.enabled).length} / ${rules.value.length}`,
    tone: 'neutral',
  },
  {
    key: 'channels',
    label: 'Notification Channels',
    value: `${configuredChannelsCount.value} Configured`,
    tone: configuredChannelsCount.value > 0 ? 'success' : 'warning',
    to: auth.isAdmin ? '/settings?tab=channels' : undefined,
  },
]);

const tabs = computed(() => [
  { id: 'incidents', label: 'Incidents', count: incidents.value.length },
  { id: 'rules', label: 'Alert Rules', count: rules.value.length },
  { id: 'slo', label: 'SLOs & Uptime' },
]);

const effectiveSloWindowDays = computed<number | null>(() => {
  const fromSlo = slos.value.find(
    (s) => typeof s.window_days === 'number' && s.window_days > 0,
  )?.window_days;
  if (fromSlo) return fromSlo;
  const fromSettings = workspaceSettings.value?.slo_window_days;
  return typeof fromSettings === 'number' && fromSettings > 0 ? fromSettings : null;
});

const pageDescription = computed(() =>
  effectiveSloWindowDays.value !== null
    ? `Threshold alert rules, active operational incidents, and ${effectiveSloWindowDays.value}-day availability SLOs.`
    : 'Threshold alert rules, active operational incidents, and rolling availability SLOs.',
);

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

async function handleToggleSilence(rule: AlertRuleDto): Promise<void> {
  busyId.value = rule.id;
  errorMessage.value = null;
  const muted = rule.silenced_until && Date.parse(rule.silenced_until) > Date.now();
  const nextSilence = muted ? null : new Date(Date.now() + 3600_000).toISOString();
  try {
    const res = await updateAlertRule(rule.id, { silenced_until: nextSilence });
    rules.value = rules.value.map((r) => (r.id === rule.id ? res.data : r));
    actionNotice.value = muted ? `Unmuted "${rule.name}".` : `Silenced "${rule.name}" for 1h.`;
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to update rule silence window.';
  } finally {
    busyId.value = null;
  }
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
    <PageHeader
      title="Alerts & SLOs"
      :description="pageDescription"
    >
      <template #actions>
        <button
          v-if="workbench === 'triage' && auth.isOperatorOrHigher && activeTab === 'rules'"
          type="button"
          class="btn btn-primary btn-sm"
          @click="openCreateRule"
        >
          <BaseIcon name="plus" :size="14" /><span>Create Rule</span>
        </button>
        <button
          v-if="workbench === 'triage'"
          type="button"
          class="btn btn-secondary btn-sm"
          :disabled="loading"
          @click="loadAll"
        >
          <span v-if="loading" class="spinner" aria-hidden="true" /><BaseIcon v-else name="refresh" :size="14" />
          <span>Sync</span>
        </button>
        <button
          v-else
          type="button"
          class="btn btn-secondary btn-sm"
          @click="certRadarRef?.loadRadar()"
        >
          <BaseIcon name="refresh" :size="14" />
          <span>Sync</span>
        </button>
      </template>
    </PageHeader>

    <div class="workbench-nav-row">
      <div class="segmented-control" role="group" aria-label="Alerts Workbench">
        <button
          type="button"
          class="segmented-btn"
          :class="{ 'is-active': workbench === 'triage' }"
          :aria-pressed="workbench === 'triage'"
          data-testid="alerts-view-triage"
          @click="selectWorkbench('triage')"
        >
          Active Triage &amp; Rules
        </button>
        <button
          type="button"
          class="segmented-btn"
          :class="{ 'is-active': workbench === 'certs' }"
          :aria-pressed="workbench === 'certs'"
          data-testid="alerts-view-certs"
          @click="selectWorkbench('certs')"
        >
          Certificate Radar
        </button>
      </div>
    </div>

    <template v-if="workbench === 'triage'">
      <div v-if="actionNotice" class="notice-banner" role="status">
        <span>{{ actionNotice }}</span>
        <button type="button" class="btn btn-ghost btn-xs" @click="actionNotice = null">Dismiss</button>
      </div>

      <div v-if="errorMessage" class="alert-banner" role="alert">
        <BaseIcon name="alert-circle" :size="16" />
        <span class="err-copy">{{ errorMessage }}</span>
        <button type="button" class="btn btn-secondary btn-xs" @click="loadAll">Retry</button>
      </div>

      <CompactSummaryStrip :items="summaryItems" />
      <UnderlineTabs v-model="activeTab" :tabs="tabs" query-param="tab" sync-url />

      <IncidentsTab
        v-if="activeTab === 'incidents'"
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
        @update:search="search = $event"
        @update:status-filter="statusFilter = $event"
        @update:severity-filter="severityFilter = $event"
        @select="handleSelectIncident"
        @ack="handleAck"
        @resolve="handleResolve"
        @inspect="handleInspectIncident"
        @retry="loadAll"
        @load-more="loadMoreIncidents"
      />

      <AlertRulesTab
        v-else-if="activeTab === 'rules'"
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
        @edit="openEditRule"
        @delete="handleDeleteRule"
        @create="openCreateRule"
        @retry="loadAll"
        @load-more="loadMoreRules"
      />

      <SloTab v-else :slos="slos" :window-days="effectiveSloWindowDays" :loading="loading" :error="errorMessage" @retry="loadAll" />
    </template>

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
.workbench-nav-row { display: flex; align-items: center; justify-content: flex-start; min-width: 0; }
.notice-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 8px 12px;
  border-radius: var(--rounded-md);
  background-color: var(--color-status-online-bg);
  border: 1px solid var(--color-border-subtle);
  font-size: var(--text-caption);
}
.err-copy { flex: 1; }
</style>
