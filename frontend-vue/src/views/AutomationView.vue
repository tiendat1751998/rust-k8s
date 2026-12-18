<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import {
  deletePlaybook,
  listPlaybooks,
  mapAuditEventToExecution,
  triggerPlaybook,
  updatePlaybook,
  type ExecutionHistoryEntry,
  type PlaybookDto,
  type PlaybookTriggerKind,
} from '@/api/automation';
import { listBackupPolicies, type BackupPolicyDto } from '@/api/backups';
import { listHosts, type HostSummaryDto } from '@/api/hosts';
import { CAPABILITY } from '@/api/iam';
import { listAuditEvents, type AuditEventDto } from '@/api/settings';
import { useAuthStore } from '@/stores/authStore';
import PageHeader from '@/components/common/PageHeader.vue';
import KpiTelemetryRibbon, { type KpiRibbonItem } from '@/components/common/KpiTelemetryRibbon.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import UnderlineTabs from '@/components/common/UnderlineTabs.vue';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import PlaybookEditorDrawer from '@/components/automation/PlaybookEditorDrawer.vue';
import ExecutionOutputDrawer from '@/components/automation/ExecutionOutputDrawer.vue';
import GitOpsWebhooksTab from '@/components/automation/GitOpsWebhooksTab.vue';
import ScriptRunnerPanel from '@/components/automation/ScriptRunnerPanel.vue';
import GitDeployAppsPanel from '@/components/automation/GitDeployAppsPanel.vue';
import FleetScheduleMatrixTab from '@/components/automation/FleetScheduleMatrixTab.vue';
import FleetSysOpsTab from '@/components/automation/FleetSysOpsTab.vue';
import { capitalizeLabel, formatRelativeTime, isAbortError, playbookCommandLabel, triggerKindLabel } from '@/utils/format';

const EXEC_STATUS = {
  SUCCEEDED: 'succeeded',
  FAILED: 'failed',
} as const;

const AUTOMATION_TAB = {
  PLAYBOOKS: 'playbooks',
  SCRIPTS: 'scripts',
  HISTORY: 'history',
  GITOPS: 'gitops',
  DEPLOY: 'deploy',
  SCHEDULES: 'schedules',
  FLEET_SYSOPS: 'fleet-sysops',
} as const;
type AutomationTab = (typeof AUTOMATION_TAB)[keyof typeof AUTOMATION_TAB];

const AUTOMATION_TAB_MAP: Record<string, AutomationTab> = {
  playbooks: AUTOMATION_TAB.PLAYBOOKS,
  scripts: AUTOMATION_TAB.SCRIPTS,
  history: AUTOMATION_TAB.HISTORY,
  gitops: AUTOMATION_TAB.GITOPS,
  deploy: AUTOMATION_TAB.DEPLOY,
  schedules: AUTOMATION_TAB.SCHEDULES,
  'fleet-sysops': AUTOMATION_TAB.FLEET_SYSOPS,
};

const route = useRoute();
const router = useRouter();
const auth = useAuthStore();

const canReadAutomation = computed<boolean>(() => auth.can(CAPABILITY.AUTOMATION_READ));
const canViewGitOps = computed<boolean>(
  () => auth.can(CAPABILITY.GITHUB_MANAGE) || !auth.isCustomPolicyOnly,
);
const canViewScripts = computed<boolean>(() => auth.can(CAPABILITY.SCRIPTS_RUN));
const canViewDeploy = computed<boolean>(() => auth.can(CAPABILITY.DEPLOY_READ));
const canViewSchedules = computed<boolean>(() =>
  auth.canAny([
    CAPABILITY.AUTOMATION_READ,
    CAPABILITY.BACKUPS_READ,
    CAPABILITY.ALERTS_READ,
    CAPABILITY.SYSOPS_READ,
    CAPABILITY.SCRIPTS_RUN,
  ]),
);
const canViewFleetSysops = computed<boolean>(() => auth.can(CAPABILITY.SYSOPS_READ));
const canReadHosts = computed<boolean>(() => auth.can(CAPABILITY.HOSTS_READ));
const canReadBackups = computed<boolean>(() => auth.can(CAPABILITY.BACKUPS_READ));
const canReadAudit = computed<boolean>(() => auth.can(CAPABILITY.AUDIT_READ));

const allowedTabIds = computed<AutomationTab[]>(() => {
  const list: AutomationTab[] = [];
  if (canReadAutomation.value) {
    list.push(AUTOMATION_TAB.PLAYBOOKS, AUTOMATION_TAB.HISTORY);
  }
  if (canViewGitOps.value) {
    list.push(AUTOMATION_TAB.GITOPS);
  }
  if (canViewScripts.value) {
    list.push(AUTOMATION_TAB.SCRIPTS);
  }
  if (canViewDeploy.value) {
    list.push(AUTOMATION_TAB.DEPLOY);
  }
  if (canViewSchedules.value) {
    list.push(AUTOMATION_TAB.SCHEDULES);
  }
  if (canViewFleetSysops.value) {
    list.push(AUTOMATION_TAB.FLEET_SYSOPS);
  }
  return list;
});
const allowedTabKey = computed(() => allowedTabIds.value.join(','));

function resolveAllowedTab(raw: unknown): AutomationTab {
  const allowed = allowedTabIds.value;
  if (typeof raw === 'string' && raw in AUTOMATION_TAB_MAP) {
    const normalized = AUTOMATION_TAB_MAP[raw];
    if (allowed.includes(normalized)) {
      return normalized;
    }
  }
  return allowed[0] ?? AUTOMATION_TAB.PLAYBOOKS;
}

const activeTab = ref<AutomationTab>(resolveAllowedTab(route.query.tab));
const gitopsRef = ref<InstanceType<typeof GitOpsWebhooksTab> | null>(null);
const scriptsRef = ref<InstanceType<typeof ScriptRunnerPanel> | null>(null);
const deployRef = ref<InstanceType<typeof GitDeployAppsPanel> | null>(null);
const schedulesRef = ref<InstanceType<typeof FleetScheduleMatrixTab> | null>(null);
const playbooks = ref<PlaybookDto[]>([]);
const auditEvents = ref<AuditEventDto[]>([]);
const sessionRuns = ref<ExecutionHistoryEntry[]>([]);
const hosts = ref<HostSummaryDto[]>([]);
const policies = ref<BackupPolicyDto[]>([]);
const loading = ref(true);
const busyId = ref<string | null>(null);
const errorMessage = ref<string | null>(null);
const actionNotice = ref<string | null>(null);
const search = ref('');
const triggerFilter = ref<'all' | PlaybookTriggerKind>('all');
const editorOpen = ref(false);
const editingPlaybook = ref<PlaybookDto | null>(null);
const outputEntry = ref<ExecutionHistoryEntry | null>(null);

let controller: AbortController | null = null;
const EXEC_ACTIONS = new Set(['automation.playbook.executed', 'automation.playbook.failed', 'automation.skipped_unapproved']);

watch(
  () => route.query.tab,
  (q) => {
    const resolved = resolveAllowedTab(q);
    activeTab.value = resolved;
    if (allowedTabIds.value.length > 0 && typeof q === 'string' && q !== resolved) {
      void router.replace({ query: { ...route.query, tab: resolved } });
    }
  },
  { immediate: true },
);

watch(allowedTabKey, () => {
  if (allowedTabIds.value.length > 0 && !allowedTabIds.value.includes(activeTab.value)) {
    const fallback = resolveAllowedTab(route.query.tab);
    activeTab.value = fallback;
    if (typeof route.query.tab === 'string' && route.query.tab !== fallback) {
      void router.replace({ query: { ...route.query, tab: fallback } });
    }
  }
});

const hostNames = computed(() => new Map(hosts.value.map((h) => [h.id, h.hostname])));
const asPlaybook = (row: Record<string, unknown>): PlaybookDto => row as unknown as PlaybookDto;
const asExec = (row: Record<string, unknown>): ExecutionHistoryEntry => row as unknown as ExecutionHistoryEntry;

const playbookColumns: TableColumn[] = [
  { key: 'name', label: 'Playbook Name' },
  { key: 'trigger', label: 'Trigger Kind' },
  { key: 'command', label: 'Compiled AgentCommand', mono: true },
  { key: 'next_run', label: 'Schedule / Next Run', mono: true },
  { key: 'enabled', label: 'Enabled' },
  { key: 'last_triggered', label: 'Last Triggered', mono: true },
  { key: 'actions', label: 'Actions', align: 'right' },
];

const historyColumns: TableColumn[] = [
  { key: 'id', label: 'Execution ID', mono: true },
  { key: 'playbook', label: 'Playbook & Command' },
  { key: 'node', label: 'Target Node', mono: true },
  { key: 'source', label: 'Trigger Source' },
  { key: 'duration', label: 'Duration', align: 'right', mono: true },
  { key: 'status', label: 'Status' },
  { key: 'actions', label: 'Actions', align: 'right' },
];

const filteredPlaybooks = computed(() => {
  const q = search.value.trim().toLowerCase();
  return playbooks.value.filter((pb) => {
    if (triggerFilter.value !== 'all' && pb.trigger_kind !== triggerFilter.value) return false;
    return !q || pb.name.toLowerCase().includes(q) || pb.compiled_command.kind.toLowerCase().includes(q);
  });
});

const historyEntries = computed<ExecutionHistoryEntry[]>(() => {
  const fromAudit = auditEvents.value
    .filter((ev) => EXEC_ACTIONS.has(ev.action))
    .map((ev) => mapAuditEventToExecution(ev, hostNames.value));
  return [...sessionRuns.value, ...fromAudit];
});

const filteredHistory = computed(() => {
  const q = search.value.trim().toLowerCase();
  return historyEntries.value.filter(
    (e) => !q || e.playbookName.toLowerCase().includes(q) || e.commandKind.toLowerCase().includes(q) || e.nodeLabel.toLowerCase().includes(q),
  );
});

const summaryItems = computed<KpiRibbonItem[]>(() => {
  const totalPlaybooks = playbooks.value.length;
  const enabledCount = playbooks.value.filter((p) => p.enabled).length;
  const preApprovedCount = playbooks.value.filter((p) => p.pre_approved).length;
  const totalExec = historyEntries.value.length;
  const failedExec = historyEntries.value.filter((e) => e.status === EXEC_STATUS.FAILED).length;
  const okExec = historyEntries.value.filter((e) => e.status === EXEC_STATUS.SUCCEEDED).length;
  const rate = totalExec > 0 ? `${((okExec / totalExec) * 100).toFixed(0)}%` : '--';
  const pausedCount = totalPlaybooks - enabledCount;
  const activeSubtitle =
    totalPlaybooks > 0
      ? [
          preApprovedCount > 0 ? `${preApprovedCount} pre-approved` : '',
          pausedCount > 0 ? `${pausedCount} paused` : '',
        ]
          .filter(Boolean)
          .join(' · ') || undefined
      : undefined;
  return [
    {
      key: 'active',
      label: 'Active Playbooks',
      value: `${enabledCount} / ${totalPlaybooks}`,
      tone: enabledCount > 0 ? 'success' : 'neutral',
      icon: 'zap',
      ...(activeSubtitle ? { subtitle: activeSubtitle } : {}),
    },
    {
      key: 'exec',
      label: 'Executions (24h)',
      value: auth.isAdmin || totalExec > 0 ? totalExec : '--',
      tone: 'neutral',
      icon: 'terminal',
      ...(totalExec > 0
        ? { subtitle: `${okExec} succeeded · ${failedExec} failed` }
        : !auth.isAdmin
          ? { subtitle: 'Admin access required' }
          : {}),
    },
    {
      key: 'rate',
      label: 'Success Rate',
      value: rate,
      tone: totalExec > 0 && failedExec === 0 ? 'success' : 'neutral',
      icon: 'check-circle',
      ...(totalExec > 0 ? { subtitle: `${okExec} of ${totalExec} runs` } : {}),
    },
    {
      key: 'failed',
      label: 'Failed Runs',
      value: failedExec,
      tone: failedExec > 0 ? 'danger' : 'neutral',
      icon: 'alert-triangle',
      ...(failedExec > 0 ? { subtitle: `${failedExec} failed` } : {}),
    },
  ];
});

const tabs = computed(() => [
  ...(canReadAutomation.value
    ? [
        { id: AUTOMATION_TAB.PLAYBOOKS, label: 'Playbooks', count: playbooks.value.length },
        { id: AUTOMATION_TAB.HISTORY, label: 'Execution History' },
      ]
    : []),
  ...(canViewGitOps.value ? [{ id: AUTOMATION_TAB.GITOPS, label: 'GitOps Webhooks' }] : []),
  ...(canViewScripts.value ? [{ id: AUTOMATION_TAB.SCRIPTS, label: 'Script Runner' }] : []),
  ...(canViewDeploy.value ? [{ id: AUTOMATION_TAB.DEPLOY, label: 'Git Deploy Apps' }] : []),
  ...(canViewSchedules.value ? [{ id: AUTOMATION_TAB.SCHEDULES, label: 'Schedule Matrix' }] : []),
  ...(canViewFleetSysops.value ? [{ id: AUTOMATION_TAB.FLEET_SYSOPS, label: 'Fleet SysOps' }] : []),
]);

const isStandaloneTab = computed(
  () =>
    !canReadAutomation.value ||
    activeTab.value === AUTOMATION_TAB.GITOPS ||
    activeTab.value === AUTOMATION_TAB.SCRIPTS ||
    activeTab.value === AUTOMATION_TAB.DEPLOY ||
    (activeTab.value === AUTOMATION_TAB.SCHEDULES && canViewSchedules.value) ||
    (activeTab.value === AUTOMATION_TAB.FLEET_SYSOPS && canViewFleetSysops.value),
);

function handleRefresh(): void {
  if (activeTab.value === AUTOMATION_TAB.GITOPS && canViewGitOps.value) {
    void gitopsRef.value?.loadWebhooks();
    return;
  }
  if (activeTab.value === AUTOMATION_TAB.SCRIPTS && canViewScripts.value) {
    void scriptsRef.value?.refreshAll();
    return;
  }
  if (activeTab.value === AUTOMATION_TAB.DEPLOY && canViewDeploy.value) {
    void deployRef.value?.refreshAll();
    return;
  }
  if (activeTab.value === AUTOMATION_TAB.SCHEDULES && canViewSchedules.value) {
    void schedulesRef.value?.refresh();
    return;
  }
  if (activeTab.value === AUTOMATION_TAB.FLEET_SYSOPS && canViewFleetSysops.value) {
    void loadAll();
    return;
  }
  if (canReadAutomation.value) {
    void loadAll();
  }
}

function commandTargetSummary(pb: PlaybookDto): string {
  const cmd = pb.compiled_command;
  const label = playbookCommandLabel(cmd.kind);
  if ('node_id' in cmd) return `${label} · ${hostNames.value.get(cmd.node_id) ?? cmd.node_id.slice(0, 8)}`;
  return `${label} · ${cmd.policy_id.slice(0, 8)}`;
}

function triggerFilterSummary(pb: PlaybookDto): string {
  const parts: string[] = [];
  if (pb.trigger_filter?.severity) parts.push(`${capitalizeLabel(pb.trigger_filter.severity)} severity`);
  if (pb.trigger_filter?.cron_expr) parts.push(pb.trigger_filter.cron_expr);
  if (pb.trigger_filter?.cooldown_secs) parts.push(`${pb.trigger_filter.cooldown_secs}s cooldown`);
  return parts.join(' · ') || 'Any match';
}

const TRIGGER_FILTER_OPTIONS: { value: 'all' | PlaybookTriggerKind; label: string }[] = [
  { value: 'all', label: 'All' },
  { value: 'incident', label: 'Incident' },
  { value: 'node_offline', label: 'Node Offline' },
  { value: 'cron', label: 'Cron Schedule' },
];

async function loadAll(): Promise<void> {
  controller?.abort();
  controller = new AbortController();
  const readPlaybooks = canReadAutomation.value;
  const readHosts = canReadHosts.value;
  const readBackups = canReadBackups.value;
  const readAudit = canReadAutomation.value && canReadAudit.value;
  if (!readPlaybooks && !readHosts && !readBackups && !readAudit) {
    playbooks.value = [];
    hosts.value = [];
    policies.value = [];
    auditEvents.value = [];
    loading.value = false;
    errorMessage.value = null;
    return;
  }
  loading.value = true;
  errorMessage.value = null;
  try {
    const [pbRes, hostRes, polRes, audRes] = await Promise.all([
      readPlaybooks
        ? listPlaybooks({ limit: 100 }, controller.signal)
        : Promise.resolve({ data: [] as PlaybookDto[] }),
      readHosts
        ? listHosts({ limit: 100 }, controller.signal).catch(() => null)
        : Promise.resolve(null),
      readBackups
        ? listBackupPolicies({ limit: 100 }, controller.signal).catch(() => null)
        : Promise.resolve(null),
      readAudit
        ? listAuditEvents({ action: 'automation.*', limit: 100 }, controller.signal).catch(() => null)
        : Promise.resolve(null),
    ]);
    playbooks.value = Array.isArray(pbRes.data) ? pbRes.data : [];
    hosts.value = hostRes?.data ?? [];
    policies.value = polRes?.data ?? [];
    auditEvents.value = audRes?.data ?? [];
  } catch (err) {
    if (isAbortError(err)) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to load automation playbooks.';
  } finally {
    loading.value = false;
  }
}

async function handleToggleEnabled(pb: PlaybookDto): Promise<void> {
  busyId.value = pb.id;
  errorMessage.value = null;
  try {
    const res = await updatePlaybook(pb.id, { enabled: !pb.enabled });
    playbooks.value = playbooks.value.map((p) => (p.id === pb.id ? res.data : p));
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to toggle playbook.';
  } finally {
    busyId.value = null;
  }
}

async function handleTrigger(pb: PlaybookDto): Promise<void> {
  busyId.value = pb.id;
  errorMessage.value = null;
  try {
    const res = await triggerPlaybook(pb.id);
    const ex = res.data;
    const entry: ExecutionHistoryEntry = {
      id: `${pb.id.slice(0, 8)}-${Date.now()}`,
      playbookName: ex.playbook_name,
      commandKind: ex.command_kind,
      nodeLabel: 'node_id' in pb.compiled_command ? (hostNames.value.get(pb.compiled_command.node_id) ?? pb.compiled_command.node_id.slice(0, 8)) : 'workspace',
      triggerSource: ex.trigger_source,
      durationMs: ex.duration_ms,
      status: ex.status,
      occurredAt: new Date().toISOString(),
      compiledCommand: pb.compiled_command,
      output: ex.output,
      error: null,
      detail: ex.detail,
    };
    if (!auth.isAdmin) {
      sessionRuns.value = [entry, ...sessionRuns.value].slice(0, 20);
    }
    outputEntry.value = entry;
    actionNotice.value = `Executed "${pb.name}" (${ex.duration_ms} ms).`;
    await loadAll();
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Playbook execution failed.';
  } finally {
    busyId.value = null;
  }
}

async function handleDelete(pb: PlaybookDto): Promise<void> {
  busyId.value = pb.id;
  errorMessage.value = null;
  try {
    await deletePlaybook(pb.id);
    playbooks.value = playbooks.value.filter((p) => p.id !== pb.id);
    actionNotice.value = `Deleted playbook "${pb.name}".`;
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to delete playbook.';
  } finally {
    busyId.value = null;
  }
}

onMounted(() => void loadAll());
onUnmounted(() => controller?.abort());
</script>

<template>
  <div class="view-container">
    <PageHeader title="Automation">
      <template #actions>
        <button v-if="auth.isAdmin && activeTab === AUTOMATION_TAB.PLAYBOOKS" type="button" class="btn btn-primary btn-sm" data-testid="new-playbook-btn" @click="editingPlaybook = null; editorOpen = true">
          <BaseIcon name="plus" :size="14" /><span>New Playbook</span>
        </button>
        <button type="button" class="btn btn-secondary btn-sm" :disabled="loading && !isStandaloneTab" @click="handleRefresh">
          <span v-if="loading && !isStandaloneTab" class="spinner" aria-hidden="true" /><BaseIcon v-else name="refresh" :size="14" /><span>Refresh</span>
        </button>
      </template>
    </PageHeader>

    <UnderlineTabs v-model="activeTab" :tabs="tabs" query-param="tab" sync-url />

    <div v-if="actionNotice && !isStandaloneTab" class="notice-banner" role="status">
      <span>{{ actionNotice }}</span>
      <button type="button" class="btn btn-ghost btn-xs" @click="actionNotice = null">Dismiss</button>
    </div>

    <div v-if="errorMessage && !isStandaloneTab" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" /><span class="err-copy">{{ errorMessage }}</span>
      <button type="button" class="btn btn-secondary btn-xs" @click="loadAll">Retry</button>
    </div>

    <KpiTelemetryRibbon v-if="!isStandaloneTab" :items="summaryItems" />

    <FilterToolbar v-if="!isStandaloneTab" v-model:search="search" :search-placeholder="activeTab === AUTOMATION_TAB.PLAYBOOKS ? 'Search playbooks or commands...' : 'Search execution history...'">
      <template v-if="activeTab === AUTOMATION_TAB.PLAYBOOKS" #filters>
        <div class="segmented-control" role="group" aria-label="Trigger filter">
          <button
            v-for="tk in TRIGGER_FILTER_OPTIONS"
            :key="tk.value"
            type="button"
            class="segmented-btn"
            :class="{ 'is-active': triggerFilter === tk.value }"
            @click="triggerFilter = tk.value"
          >
            {{ tk.label }}
          </button>
        </div>
      </template>
    </FilterToolbar>

    <OperationalTable v-if="activeTab === AUTOMATION_TAB.PLAYBOOKS && canReadAutomation" :columns="playbookColumns" :rows="(filteredPlaybooks as unknown as Record<string, unknown>[])" :loading="loading" :error="errorMessage" @retry="loadAll">
      <template #empty>
        <EmptyState
          icon="zap"
          title="No typed playbooks yet"
          description="Create an allowlisted AgentCommand playbook."
        >
          <template v-if="auth.isAdmin" #actions>
            <button type="button" class="btn btn-secondary btn-sm" @click="editingPlaybook = null; editorOpen = true">Create First Typed Playbook</button>
          </template>
        </EmptyState>
      </template>
      <template #cell-name="{ row }">
        <div class="cell-col">
          <span class="font-semibold">{{ asPlaybook(row).name }}</span>
          <span v-if="asPlaybook(row).pre_approved" class="badge badge-neutral">Pre-Approved</span>
        </div>
      </template>
      <template #cell-trigger="{ row }">
        <div class="cell-col">
          <span class="badge badge-neutral">{{ triggerKindLabel(asPlaybook(row).trigger_kind) }}</span>
          <span class="sub-copy font-mono">{{ triggerFilterSummary(asPlaybook(row)) }}</span>
        </div>
      </template>
      <template #cell-command="{ row }">{{ commandTargetSummary(asPlaybook(row)) }}</template>
      <template #cell-next_run="{ row }">{{ asPlaybook(row).next_run_at ? formatRelativeTime(asPlaybook(row).next_run_at) : 'Event-driven' }}</template>
      <template #cell-enabled="{ row }">
        <button type="button" role="switch" class="switch-btn" :class="{ 'is-on': asPlaybook(row).enabled }" :aria-checked="asPlaybook(row).enabled" :aria-label="`Toggle ${asPlaybook(row).name}`" :disabled="!auth.isAdmin || busyId === asPlaybook(row).id" @click="handleToggleEnabled(asPlaybook(row))">
          <span class="switch-track"><span class="switch-thumb" /></span>
        </button>
      </template>
      <template #cell-last_triggered="{ row }">{{ formatRelativeTime(asPlaybook(row).last_triggered_at) }}</template>
      <template #cell-actions="{ row }">
        <div class="row-actions">
          <button v-if="auth.isOperatorOrHigher" type="button" class="btn btn-secondary btn-xs" :disabled="busyId === asPlaybook(row).id" @click="handleTrigger(asPlaybook(row))">Trigger Now</button>
          <button v-if="auth.isAdmin" type="button" class="btn btn-secondary btn-xs" @click="editingPlaybook = asPlaybook(row); editorOpen = true">Edit</button>
          <button v-if="auth.isAdmin" type="button" class="btn btn-danger btn-xs" :disabled="busyId === asPlaybook(row).id" @click="handleDelete(asPlaybook(row))">Delete</button>
        </div>
      </template>
      <template #mobile-card="{ row }">
        <div class="m-head"><span class="font-semibold">{{ asPlaybook(row).name }}</span><span class="badge badge-neutral">{{ triggerKindLabel(asPlaybook(row).trigger_kind) }}</span></div>
        <div class="sub-copy font-mono">{{ commandTargetSummary(asPlaybook(row)) }}</div>
        <div class="row-actions mobile-actions">
          <button v-if="auth.isOperatorOrHigher" type="button" class="btn btn-secondary btn-xs" @click="handleTrigger(asPlaybook(row))">Trigger</button>
          <button v-if="auth.isAdmin" type="button" class="btn btn-secondary btn-xs" @click="editingPlaybook = asPlaybook(row); editorOpen = true">Edit</button>
        </div>
      </template>
    </OperationalTable>

    <ScriptRunnerPanel
      v-else-if="activeTab === AUTOMATION_TAB.SCRIPTS && canViewScripts"
      ref="scriptsRef"
      :hosts="hosts"
      :is-admin="auth.isAdmin"
      :workspace-id="auth.workspaceId"
    />

    <GitOpsWebhooksTab
      v-else-if="activeTab === AUTOMATION_TAB.GITOPS && canViewGitOps"
      ref="gitopsRef"
      :is-admin="auth.isAdmin"
      :is-operator-or-higher="auth.isOperatorOrHigher"
      :workspace-id="auth.workspaceId"
      :playbooks="playbooks"
    />

    <GitDeployAppsPanel
      v-else-if="activeTab === AUTOMATION_TAB.DEPLOY && canViewDeploy"
      ref="deployRef"
      :hosts="hosts"
      :is-admin="auth.isAdmin"
      :is-operator-or-higher="auth.isOperatorOrHigher"
      :workspace-id="auth.workspaceId"
    />

    <FleetScheduleMatrixTab
      v-else-if="activeTab === AUTOMATION_TAB.SCHEDULES && canViewSchedules"
      ref="schedulesRef"
      :workspace-id="auth.workspaceId"
      :hosts="hosts"
    />

    <FleetSysOpsTab
      v-else-if="activeTab === AUTOMATION_TAB.FLEET_SYSOPS && canViewFleetSysops"
      :hosts="hosts"
      :is-admin="auth.isAdmin"
      :workspace-id="auth.workspaceId"
    />

    <template v-else-if="activeTab === AUTOMATION_TAB.HISTORY && canReadAutomation">
      <div v-if="!auth.isAdmin" class="card role-note">
        Full historical workspace audit queries require Workspace Admin permissions. Manual executions triggered in this session remain visible below.
      </div>
      <OperationalTable :columns="historyColumns" :rows="(filteredHistory as unknown as Record<string, unknown>[])" :loading="loading" :error="errorMessage" @retry="loadAll">
        <template #empty>
          <EmptyState
            icon="terminal"
            title="No automation executions recorded"
            description="Trigger a playbook or schedule a cron run."
          />
        </template>
        <template #cell-id="{ row }">{{ asExec(row).id.slice(0, 8) }}</template>
        <template #cell-playbook="{ row }">
          <div class="cell-col"><span class="font-semibold">{{ asExec(row).playbookName }}</span><span class="sub-copy">{{ playbookCommandLabel(asExec(row).commandKind) }}</span></div>
        </template>
        <template #cell-node="{ row }">{{ asExec(row).nodeLabel }}</template>
        <template #cell-source="{ row }"><span class="badge badge-neutral">{{ triggerKindLabel(asExec(row).triggerSource) }}</span></template>
        <template #cell-duration="{ row }">{{ asExec(row).durationMs !== null ? `${asExec(row).durationMs} ms` : '--' }}</template>
        <template #cell-status="{ row }"><StatusDot :status="asExec(row).status" /></template>
        <template #cell-actions="{ row }">
          <button type="button" class="btn btn-secondary btn-xs" data-testid="inspect-exec-btn" @click="outputEntry = asExec(row)">Inspect Output</button>
        </template>
      </OperationalTable>
    </template>

    <EmptyState
      v-else
      icon="lock"
      title="No automation modules available"
      description="Your current IAM policy does not grant access to playbooks, scripts, webhooks, or Git deploy apps."
    />

    <PlaybookEditorDrawer :open="editorOpen" :playbook="editingPlaybook" :hosts="hosts" :policies="policies" @close="editorOpen = false" @saved="loadAll" />
    <ExecutionOutputDrawer :open="Boolean(outputEntry)" :entry="outputEntry" @close="outputEntry = null" />
  </div>
</template>

<style scoped>
.notice-banner { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 12px 16px; border-radius: var(--rounded-lg); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); box-shadow: var(--shadow-card-specular); font-size: var(--text-caption); }
.role-note { padding: 12px 16px; border-radius: var(--rounded-lg); background-color: var(--surface-2); box-shadow: var(--shadow-card-specular); font-size: var(--text-caption); color: var(--text-secondary); }
.err-copy { flex: 1; }
.cell-col { display: flex; flex-direction: column; gap: 4px; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.row-actions { display: inline-flex; align-items: center; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
.mobile-actions { justify-content: flex-start; }
.m-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.switch-btn { min-width: 36px; min-height: 24px; padding: 2px 0; border: 0; border-radius: 999px; background: transparent; display: inline-flex; align-items: center; justify-content: center; }
.switch-btn:focus-visible { outline: var(--focus-ring-width) solid var(--focus-ring); outline-offset: 1px; }
.switch-btn:disabled { opacity: 0.55; cursor: not-allowed; }
.switch-track { width: 36px; height: 20px; padding: 2px; border-radius: 999px; border: 1px solid var(--color-border-strong); background-color: var(--bg-field); display: inline-flex; align-items: center; transition: background-color 0.14s ease, border-color 0.14s ease; }
.switch-btn.is-on .switch-track { background-color: var(--color-primary); border-color: var(--color-primary); justify-content: flex-end; }
.switch-thumb { width: 14px; height: 14px; border-radius: 50%; background-color: var(--color-primary-contrast); box-shadow: var(--shadow-xs); }
@media (max-width: 767.98px) {
  .switch-btn { min-width: 44px; min-height: 44px; }
}
</style>
