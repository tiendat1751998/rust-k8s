<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import type { RouteLocationRaw } from 'vue-router';
import {
  ACTION_BACKUP_ETCD_POLICY_MUTATE,
  ACTION_PLAYBOOK_TRIGGER,
  ACTION_SCRIPT_SCHEDULE_MUTATE,
  APPROVAL_UUID_REGEX,
  buildBackupPolicyEtcdUpsertApprovalPayload,
  buildScriptScheduleMutateApprovalPayload,
} from '@/api/approvals';
import {
  BACKUP_DRIVER,
  getBackupPolicy,
  normalizeX25519PublicKeyToHex64,
} from '@/api/backups';
import { sha256HexBytes } from '@/api/hostFiles';
import type { HostSummaryDto } from '@/api/hosts';
import { CAPABILITY, RESOURCE_KIND, type PermissionTarget } from '@/api/iam';
import {
  SCHEDULE_MATRIX_ACTION,
  SCHEDULE_SOURCE_KIND,
  executeScheduleMatrixAction,
  fetchFleetScheduleMatrix,
  type FleetScheduleItemDto,
  type FleetScheduleMatrixResponse,
  type ScheduleMatrixAction,
  type ScheduleSourceKind,
} from '@/api/observabilityDash';
import {
  ACTION_SCRIPT_RUN,
  buildScriptRunApprovalPayload,
  listScriptTemplates,
  type ScriptTemplateDto,
} from '@/api/scripts';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import KpiTelemetryRibbon, { type KpiRibbonItem } from '@/components/common/KpiTelemetryRibbon.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import { capitalizeLabel, formatRelativeTime, formatUtcTimestamp, isAbortError } from '@/utils/format';

const FILTER_ALL = 'all' as const;
const SCRIPT_TEMPLATE_PAGE_LIMIT = 100;
const MAX_SCRIPT_TEMPLATE_PAGES = 20;
const DETAIL_PRIORITY_KEYS = [
  'run_id',
  'execution_id',
  'job_id',
  'id',
  'status',
  'last_status_code',
  'last_latency_ms',
] as const;
type ScheduleKindFilter = typeof FILTER_ALL | ScheduleSourceKind;

interface PendingGovAction {
  item: FleetScheduleItemDto;
  action: ScheduleMatrixAction;
  actionKind: string;
  targetId: string;
  payload: Record<string, unknown>;
  requiresStepUp: boolean;
  summary: string;
}

const KIND_META: Record<
  ScheduleSourceKind,
  { label: string; badgeClass: string; countKey: keyof FleetScheduleMatrixResponse['counts'] }
> = {
  [SCHEDULE_SOURCE_KIND.BACKUP_POLICY]: {
    label: 'Backup Policies',
    badgeClass: 'badge-sky',
    countKey: 'backup_policy',
  },
  [SCHEDULE_SOURCE_KIND.CRON_PLAYBOOK]: {
    label: 'Cron Playbooks',
    badgeClass: 'badge-teal',
    countKey: 'cron_playbook',
  },
  [SCHEDULE_SOURCE_KIND.UPTIME_PROBE]: {
    label: 'Uptime Probes',
    badgeClass: 'badge-emerald',
    countKey: 'uptime_probe',
  },
  [SCHEDULE_SOURCE_KIND.HOST_CRON]: {
    label: 'Host Crons',
    badgeClass: 'badge-amber',
    countKey: 'host_cron',
  },
  [SCHEDULE_SOURCE_KIND.SCHEDULED_SCRIPT]: {
    label: 'Scheduled Scripts',
    badgeClass: 'badge-sky',
    countKey: 'scheduled_script',
  },
};

const STATUS_DOT_MAP: Record<string, string> = {
  succeeded: 'online',
  ok: 'online',
  up: 'online',
  healthy: 'online',
  running: 'warning',
  pending: 'warning',
  degraded: 'warning',
  failed: 'offline',
  error: 'offline',
  down: 'offline',
};

const props = withDefaults(
  defineProps<{
    workspaceId: string;
    hosts?: HostSummaryDto[];
  }>(),
  {
    hosts: () => [],
  },
);

const auth = useAuthStore();
const appStore = useAppStore();

const loading = ref<boolean>(true);
const errorMessage = ref<string | null>(null);
const actionNotice = ref<string | null>(null);
const busyActionKey = ref<string | null>(null);
const pendingGov = ref<PendingGovAction | null>(null);
const govApprovalId = ref<string>('');
const govSubmitting = ref<boolean>(false);
const matrix = ref<FleetScheduleMatrixResponse | null>(null);
const kindFilter = ref<ScheduleKindFilter>(FILTER_ALL);
const search = ref<string>('');

let controller: AbortController | null = null;
let actionController: AbortController | null = null;
let awaitingStepUp = false;

const asItem = (row: Record<string, unknown>): FleetScheduleItemDto =>
  row as unknown as FleetScheduleItemDto;

const visibleKinds = computed<ScheduleSourceKind[]>(() => matrix.value?.visible_kinds ?? []);

const filterOptions = computed<Array<{ id: ScheduleKindFilter; label: string; count: number }>>(() => {
  const counts = matrix.value?.counts;
  const opts: Array<{ id: ScheduleKindFilter; label: string; count: number }> = [
    { id: FILTER_ALL, label: 'All', count: counts?.total ?? 0 },
  ];
  for (const kind of visibleKinds.value) {
    const meta = KIND_META[kind];
    if (meta) {
      opts.push({ id: kind, label: meta.label, count: counts?.[meta.countKey] ?? 0 });
    }
  }
  return opts;
});

watch(visibleKinds, (kinds) => {
  if (kindFilter.value !== FILTER_ALL && !kinds.includes(kindFilter.value)) {
    kindFilter.value = FILTER_ALL;
  }
});

const filteredItems = computed<FleetScheduleItemDto[]>(() => {
  const items = matrix.value?.items ?? [];
  const q = search.value.trim().toLowerCase();
  return items.filter((item) => {
    if (kindFilter.value !== FILTER_ALL && item.source_kind !== kindFilter.value) return false;
    if (!q) return true;
    return (
      item.name.toLowerCase().includes(q) ||
      item.schedule_expr.toLowerCase().includes(q) ||
      (item.hostname ?? '').toLowerCase().includes(q) ||
      (item.detail ?? '').toLowerCase().includes(q) ||
      (item.last_status ?? '').toLowerCase().includes(q)
    );
  });
});

const summaryItems = computed<KpiRibbonItem[]>(() => {
  const c = matrix.value?.counts;
  const enabledCount = (matrix.value?.items ?? []).filter((i) => i.enabled).length;
  return [
    {
      key: 'total',
      label: 'Scheduled Jobs',
      value: c?.total ?? 0,
      tone: 'neutral',
      icon: 'lucide:clock',
      subtitle: `${enabledCount} enabled`,
    },
    {
      key: 'backups',
      label: 'Backup Policies',
      value: c?.backup_policy ?? 0,
      tone: 'neutral',
      icon: 'database',
    },
    {
      key: 'playbooks',
      label: 'Playbooks & Scripts',
      value: (c?.cron_playbook ?? 0) + (c?.scheduled_script ?? 0),
      tone: 'neutral',
      icon: 'zap',
      subtitle: `${c?.cron_playbook ?? 0} playbooks · ${c?.scheduled_script ?? 0} scripts`,
    },
    {
      key: 'probes',
      label: 'Probes & Host Crons',
      value: (c?.uptime_probe ?? 0) + (c?.host_cron ?? 0),
      tone: 'neutral',
      icon: 'activity',
      subtitle: `${c?.uptime_probe ?? 0} probes · ${c?.host_cron ?? 0} host crons`,
    },
  ];
});

const columns: TableColumn[] = [
  { key: 'name', label: 'Schedule Name', sortable: true },
  { key: 'source_kind', label: 'Source', sortable: true },
  { key: 'schedule_expr', label: 'Expression', mono: true, sortable: true },
  { key: 'hostname', label: 'Target Node', mono: true, sortable: true },
  { key: 'enabled', label: 'State', sortable: true },
  { key: 'next_run_at', label: 'Next Run', mono: true, sortable: true },
  { key: 'last_status', label: 'Last Run', mono: true },
  { key: 'actions', label: 'Controls', align: 'right' },
];

const isUnrestrictedAdmin = computed(() => auth.isAdmin && !auth.isCustomPolicyOnly);

const nodeClusterMap = computed<Map<string, string | null>>(
  () => new Map(props.hosts.map((h) => [h.id, h.cluster_id ?? null])),
);

function itemNodeTarget(item: FleetScheduleItemDto): PermissionTarget | undefined {
  if (!item.node_id) return undefined;
  const clusterId = nodeClusterMap.value.get(item.node_id) ?? undefined;
  return {
    resourceKind: RESOURCE_KIND.NODE,
    resourceId: item.node_id,
    nodeId: item.node_id,
    ...(clusterId ? { clusterId } : {}),
  };
}

function isEtcdBackupItem(item: FleetScheduleItemDto): boolean {
  return (
    item.source_kind === SCHEDULE_SOURCE_KIND.BACKUP_POLICY &&
    Boolean(item.detail?.trim().toLowerCase().startsWith('etcd'))
  );
}

function canToggleItem(item: FleetScheduleItemDto): boolean {
  if (item.source_kind === SCHEDULE_SOURCE_KIND.HOST_CRON) return false;
  if (item.source_kind === SCHEDULE_SOURCE_KIND.UPTIME_PROBE) {
    return auth.can(CAPABILITY.ALERTS_WRITE);
  }
  const nodeTarget = itemNodeTarget(item);
  if (item.source_kind === SCHEDULE_SOURCE_KIND.BACKUP_POLICY) {
    if (!auth.can(CAPABILITY.BACKUPS_WRITE, nodeTarget)) return false;
    if (isEtcdBackupItem(item)) return isUnrestrictedAdmin.value;
    return auth.isCustomPolicyOnly || auth.isAdmin;
  }
  if (item.source_kind === SCHEDULE_SOURCE_KIND.CRON_PLAYBOOK) {
    if (!auth.can(CAPABILITY.AUTOMATION_WRITE, nodeTarget)) return false;
    return auth.isCustomPolicyOnly || auth.isAdmin;
  }
  if (item.source_kind === SCHEDULE_SOURCE_KIND.SCHEDULED_SCRIPT) {
    if (!auth.can(CAPABILITY.SCRIPTS_RUN, nodeTarget)) return false;
    if (!item.enabled) return isUnrestrictedAdmin.value;
    return auth.isCustomPolicyOnly || auth.isAdmin;
  }
  return false;
}

function canTriggerItem(item: FleetScheduleItemDto): boolean {
  if (item.source_kind === SCHEDULE_SOURCE_KIND.HOST_CRON) return false;
  if (item.source_kind === SCHEDULE_SOURCE_KIND.UPTIME_PROBE) {
    return auth.can(CAPABILITY.ALERTS_WRITE);
  }
  const nodeTarget = itemNodeTarget(item);
  if (item.source_kind === SCHEDULE_SOURCE_KIND.BACKUP_POLICY) {
    return auth.can(CAPABILITY.BACKUPS_WRITE, nodeTarget);
  }
  if (item.source_kind === SCHEDULE_SOURCE_KIND.CRON_PLAYBOOK) {
    return auth.can(CAPABILITY.AUTOMATION_WRITE, nodeTarget);
  }
  if (item.source_kind === SCHEDULE_SOURCE_KIND.SCHEDULED_SCRIPT) {
    if (!auth.can(CAPABILITY.SCRIPTS_RUN, nodeTarget)) return false;
    return auth.isCustomPolicyOnly || auth.isAdmin;
  }
  return false;
}

function pastTenseActionVerb(action: ScheduleMatrixAction): string {
  if (action === SCHEDULE_MATRIX_ACTION.PAUSE) return 'Paused';
  if (action === SCHEDULE_MATRIX_ACTION.RESUME) return 'Resumed';
  return 'Triggered';
}

function formatScheduleActionDetail(detail: Record<string, unknown> | string | null | undefined): string {
  if (detail === null || detail === undefined) return '';
  if (typeof detail === 'string') return detail.trim();
  if (typeof detail !== 'object' || Array.isArray(detail)) return '';
  const parts: string[] = [];
  const used = new Set<string>();
  for (const key of DETAIL_PRIORITY_KEYS) {
    const val = detail[key];
    if (typeof val === 'string' && val.trim()) {
      parts.push(`${key}=${val.trim()}`);
      used.add(key);
    } else if (typeof val === 'number' || typeof val === 'boolean') {
      parts.push(`${key}=${String(val)}`);
      used.add(key);
    }
    if (parts.length >= 3) break;
  }
  if (parts.length === 0) {
    for (const [key, val] of Object.entries(detail)) {
      if (used.has(key)) continue;
      if (typeof val === 'string' && val.trim()) {
        parts.push(`${key}=${val.trim()}`);
      } else if (typeof val === 'number' || typeof val === 'boolean') {
        parts.push(`${key}=${String(val)}`);
      }
      if (parts.length >= 3) break;
    }
  }
  return parts.join(', ');
}

async function resolveScriptTemplateById(
  templateId: string,
  signal?: AbortSignal,
): Promise<ScriptTemplateDto> {
  let cursor: string | undefined;
  for (let page = 0; page < MAX_SCRIPT_TEMPLATE_PAGES; page += 1) {
    const res = await listScriptTemplates(
      { limit: SCRIPT_TEMPLATE_PAGE_LIMIT, ...(cursor ? { cursor } : {}) },
      signal,
    );
    const items = Array.isArray(res.data) ? res.data : [];
    const match = items.find((tpl) => tpl.id === templateId);
    if (match) return match;
    const nextCursor = res.meta?.next_cursor ?? null;
    if (!res.meta?.has_more || !nextCursor || nextCursor === cursor) {
      break;
    }
    cursor = nextCursor;
  }
  throw new Error('Scheduled script template not found in workspace.');
}

function actionKey(item: FleetScheduleItemDto, action: ScheduleMatrixAction): string {
  return `${item.source_kind}:${item.id}:${action}`;
}

function isRowBusy(item: FleetScheduleItemDto): boolean {
  return Boolean(busyActionKey.value && busyActionKey.value.startsWith(`${item.source_kind}:${item.id}:`));
}

function needsGovernedPrompt(item: FleetScheduleItemDto, action: ScheduleMatrixAction): boolean {
  if (
    item.source_kind === SCHEDULE_SOURCE_KIND.BACKUP_POLICY &&
    isEtcdBackupItem(item) &&
    action !== SCHEDULE_MATRIX_ACTION.TRIGGER
  ) {
    return true;
  }
  if (
    item.source_kind === SCHEDULE_SOURCE_KIND.SCHEDULED_SCRIPT &&
    (action === SCHEDULE_MATRIX_ACTION.RESUME || action === SCHEDULE_MATRIX_ACTION.TRIGGER)
  ) {
    return true;
  }
  if (
    item.source_kind === SCHEDULE_SOURCE_KIND.CRON_PLAYBOOK &&
    action === SCHEDULE_MATRIX_ACTION.TRIGGER &&
    !auth.canBypassFourEyes
  ) {
    return true;
  }
  return false;
}

async function prepareGovernedPrompt(
  item: FleetScheduleItemDto,
  action: ScheduleMatrixAction,
): Promise<void> {
  const key = actionKey(item, action);
  if (busyActionKey.value) return;
  busyActionKey.value = key;
  errorMessage.value = null;
  actionController?.abort();
  const ctrl = new AbortController();
  actionController = ctrl;
  try {
    if (item.source_kind === SCHEDULE_SOURCE_KIND.BACKUP_POLICY) {
      const polRes = await getBackupPolicy(item.id, ctrl.signal);
      if (ctrl.signal.aborted) return;
      const pol = polRes.data;
      const hex64 = normalizeX25519PublicKeyToHex64(pol.x25519_public_key);
      if (!hex64) throw new Error('Backup policy has an invalid X25519 public key.');
      const payload = buildBackupPolicyEtcdUpsertApprovalPayload({
        node_id: pol.node_id,
        policy_id: pol.id,
        name: pol.name,
        driver: BACKUP_DRIVER.ETCD,
        target_path_or_db: pol.target_path_or_db,
        secret_ref: pol.secret_ref,
        x25519_public_key: hex64,
        dest_kind: pol.dest_kind,
        dest_uri: pol.dest_uri,
        cron_expr: pol.cron_expr,
      });
      pendingGov.value = {
        item,
        action,
        actionKind: ACTION_BACKUP_ETCD_POLICY_MUTATE,
        targetId: pol.id,
        payload,
        requiresStepUp: true,
        summary: `${capitalizeLabel(action)} etcd Backup Policy (${pol.name})`,
      };
    } else if (item.source_kind === SCHEDULE_SOURCE_KIND.SCHEDULED_SCRIPT) {
      const tpl = await resolveScriptTemplateById(item.id, ctrl.signal);
      if (ctrl.signal.aborted) return;
      const sha = await sha256HexBytes(new TextEncoder().encode(tpl.script_body));
      if (!sha) throw new Error('WebCrypto SHA-256 unavailable while building script approval payload.');
      if (ctrl.signal.aborted) return;
      if (action === SCHEDULE_MATRIX_ACTION.RESUME) {
        const payload = buildScriptScheduleMutateApprovalPayload({
          template_id: tpl.id,
          cron_enabled: true,
          cron_expr: tpl.cron_expr ?? item.schedule_expr,
          target_node_ids: tpl.cron_target_node_ids ?? [],
          script_sha256: sha,
        });
        pendingGov.value = {
          item,
          action,
          actionKind: ACTION_SCRIPT_SCHEDULE_MUTATE,
          targetId: tpl.id,
          payload,
          requiresStepUp: true,
          summary: `Resume Scheduled Script (${tpl.name})`,
        };
      } else {
        const payload = buildScriptRunApprovalPayload({
          shell: tpl.shell,
          scriptSha256: sha,
          timeoutSecs: tpl.timeout_secs,
          workingDir: tpl.working_dir ?? null,
          nodeIds: tpl.cron_target_node_ids ?? [],
        });
        pendingGov.value = {
          item,
          action,
          actionKind: ACTION_SCRIPT_RUN,
          targetId: props.workspaceId,
          payload,
          requiresStepUp: true,
          summary: `Trigger Scheduled Script (${tpl.name})`,
        };
      }
    } else {
      pendingGov.value = {
        item,
        action,
        actionKind: ACTION_PLAYBOOK_TRIGGER,
        targetId: item.id,
        payload: { playbook_id: item.id },
        requiresStepUp: false,
        summary: `Trigger Playbook (${item.name})`,
      };
    }
    govApprovalId.value = '';
  } catch (err) {
    if (!isAbortError(err) && !ctrl.signal.aborted) {
      errorMessage.value =
        err instanceof Error ? err.message : 'Failed to prepare governed schedule action.';
    }
  } finally {
    if (actionController === ctrl) actionController = null;
    if (busyActionKey.value === key) busyActionKey.value = null;
  }
}

async function runDirectAction(
  item: FleetScheduleItemDto,
  action: ScheduleMatrixAction,
): Promise<void> {
  if (needsGovernedPrompt(item, action)) {
    await prepareGovernedPrompt(item, action);
    return;
  }
  const key = actionKey(item, action);
  if (busyActionKey.value) return;
  busyActionKey.value = key;
  errorMessage.value = null;
  actionNotice.value = null;
  actionController?.abort();
  const ctrl = new AbortController();
  actionController = ctrl;
  try {
    const res = await executeScheduleMatrixAction(item.source_kind, item.id, action, {
      signal: ctrl.signal,
    });
    const detailText = formatScheduleActionDetail(res.data.detail);
    actionNotice.value = `${pastTenseActionVerb(action)} "${item.name}"${detailText ? ` (${detailText})` : ''}.`;
    await refresh();
  } catch (err) {
    if (!isAbortError(err)) {
      errorMessage.value = err instanceof Error ? err.message : `Failed to ${action} schedule.`;
    }
  } finally {
    if (busyActionKey.value === key) busyActionKey.value = null;
  }
}

async function confirmGovernedAction(): Promise<void> {
  const gov = pendingGov.value;
  if (!gov || govSubmitting.value) return;
  if (!auth.canBypassFourEyes && !APPROVAL_UUID_REGEX.test(govApprovalId.value.trim())) {
    errorMessage.value = 'Approved 4-Eyes ticket UUID is required before executing this action.';
    return;
  }
  govSubmitting.value = true;
  errorMessage.value = null;
  actionNotice.value = null;
  actionController?.abort();
  const ctrl = new AbortController();
  actionController = ctrl;
  try {
    let stepUpToken: string | undefined;
    if (gov.requiresStepUp) {
      awaitingStepUp = true;
      try {
        const tok = await appStore.requestStepUp({
          actionSummary: gov.summary,
          resourceId: gov.targetId,
          action: gov.actionKind,
          targetId: gov.targetId,
        });
        if (!tok || ctrl.signal.aborted) return;
        stepUpToken = tok;
      } finally {
        awaitingStepUp = false;
      }
    }
    const res = await executeScheduleMatrixAction(gov.item.source_kind, gov.item.id, gov.action, {
      signal: ctrl.signal,
      stepUpToken,
      approvalRequestId: govApprovalId.value.trim() || undefined,
      stepUpAction: gov.actionKind,
      stepUpTargetId: gov.targetId,
      stepUpSummary: gov.summary,
    });
    if (ctrl.signal.aborted) return;
    const detailText = formatScheduleActionDetail(res.data.detail);
    actionNotice.value = `${pastTenseActionVerb(gov.action)} "${gov.item.name}"${detailText ? ` (${detailText})` : ''}.`;
    pendingGov.value = null;
    govApprovalId.value = '';
    await refresh();
  } catch (err) {
    if (!isAbortError(err) && !ctrl.signal.aborted) {
      errorMessage.value = err instanceof Error ? err.message : 'Governed schedule action failed.';
    }
  } finally {
    if (actionController === ctrl) actionController = null;
    govSubmitting.value = false;
  }
}

function kindLabel(sourceKind: ScheduleSourceKind): string {
  return KIND_META[sourceKind]?.label ?? capitalizeLabel(sourceKind);
}

function kindBadgeClass(sourceKind: ScheduleSourceKind): string {
  return KIND_META[sourceKind]?.badgeClass ?? 'badge-neutral';
}

function resolveLastStatusTone(raw: string | null): string {
  if (!raw) return 'neutral';
  return STATUS_DOT_MAP[raw.trim().toLowerCase()] ?? 'neutral';
}

function resolveDeepLink(item: FleetScheduleItemDto): RouteLocationRaw {
  if (item.source_kind === SCHEDULE_SOURCE_KIND.BACKUP_POLICY) {
    return { path: '/backups', query: { tab: 'policies' } };
  }
  if (item.source_kind === SCHEDULE_SOURCE_KIND.CRON_PLAYBOOK) {
    return { path: '/automation', query: { tab: 'playbooks' } };
  }
  if (item.source_kind === SCHEDULE_SOURCE_KIND.UPTIME_PROBE) {
    return { path: '/alerts', query: { tab: 'slo' } };
  }
  if (item.source_kind === SCHEDULE_SOURCE_KIND.SCHEDULED_SCRIPT) {
    return { path: '/automation', query: { tab: 'scripts' } };
  }
  return item.node_id
    ? { path: '/hosts', query: { tab: 'sysops', node: item.node_id, panel: 'schedules' } }
    : { path: '/hosts', query: { tab: 'sysops', panel: 'schedules' } };
}

async function refresh(): Promise<void> {
  controller?.abort();
  const ctrl = new AbortController();
  controller = ctrl;
  loading.value = true;
  errorMessage.value = null;
  try {
    const res = await fetchFleetScheduleMatrix(ctrl.signal);
    if (controller !== ctrl || ctrl.signal.aborted) return;
    matrix.value = res.data;
  } catch (err) {
    if (isAbortError(err) || controller !== ctrl) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to load fleet schedule matrix.';
  } finally {
    if (controller === ctrl) {
      controller = null;
      loading.value = false;
    }
  }
}

function clearFilters(): void {
  kindFilter.value = FILTER_ALL;
  search.value = '';
}

watch(
  () => props.workspaceId,
  () => {
    actionController?.abort();
    actionController = null;
    if (awaitingStepUp) {
      awaitingStepUp = false;
      appStore.cancelStepUp();
    }
    pendingGov.value = null;
    govApprovalId.value = '';
    govSubmitting.value = false;
    busyActionKey.value = null;
    actionNotice.value = null;
    matrix.value = null;
    kindFilter.value = FILTER_ALL;
    void refresh();
  },
  { immediate: true },
);

onUnmounted(() => {
  controller?.abort();
  controller = null;
  actionController?.abort();
  actionController = null;
  if (awaitingStepUp) {
    awaitingStepUp = false;
    appStore.cancelStepUp();
  }
});

defineExpose({ refresh });
</script>

<template>
  <div class="schedule-matrix-tab" data-testid="fleet-schedule-matrix-tab">
    <KpiTelemetryRibbon :items="summaryItems" />

    <div v-if="matrix?.truncated" class="warn-banner" role="status" data-testid="schedule-matrix-truncated">
      <BaseIcon name="alert-triangle" :size="15" />
      <span>Schedule matrix results were truncated at server bounds. Narrow filters or inspect the source view directly.</span>
    </div>

    <div v-if="actionNotice" class="notice-banner" role="status" data-testid="schedule-action-notice">
      <span>{{ actionNotice }}</span>
      <button type="button" class="btn btn-ghost btn-xs" @click="actionNotice = null">Dismiss</button>
    </div>

    <div v-if="errorMessage" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="15" />
      <span class="flex-1">{{ errorMessage }}</span>
      <button type="button" class="btn btn-secondary btn-xs" @click="refresh">Retry</button>
    </div>

    <FilterToolbar v-model:search="search" search-placeholder="Search schedules, cron expressions, or hosts...">
      <template #filters>
        <div class="segmented-control schedule-filter-chips" role="group" aria-label="Schedule source kind filter">
          <button
            v-for="opt in filterOptions"
            :key="opt.id"
            type="button"
            class="segmented-btn schedule-filter-chip"
            :class="{ 'is-active': kindFilter === opt.id }"
            :aria-pressed="kindFilter === opt.id"
            :data-testid="`schedule-kind-${opt.id}`"
            @click="kindFilter = opt.id"
          >
            {{ opt.label }} ({{ opt.count }})
          </button>
        </div>
      </template>
    </FilterToolbar>

    <OperationalTable
      :columns="columns"
      :rows="(filteredItems as unknown as Record<string, unknown>[])"
      row-key="id"
      :loading="loading"
      :error="errorMessage"
      @retry="refresh"
    >
      <template #empty>
        <EmptyState
          icon="lucide:clock"
          title="No scheduled jobs match"
          :description="
            kindFilter !== FILTER_ALL || search.trim()
              ? 'No scheduled entries match active filters.'
              : 'Configure backup policies, cron playbooks, uptime probes, or managed host crons to populate the matrix.'
          "
        >
          <template v-if="kindFilter !== FILTER_ALL || search.trim()" #actions>
            <button type="button" class="btn btn-secondary btn-xs" @click="clearFilters">Reset Filters</button>
          </template>
        </EmptyState>
      </template>

      <template #cell-name="{ row }">
        <div class="cell-col">
          <span class="font-semibold">{{ asItem(row).name }}</span>
          <span v-if="asItem(row).detail" class="sub-copy font-mono truncate">{{ asItem(row).detail }}</span>
        </div>
      </template>

      <template #cell-source_kind="{ row }">
        <span class="badge font-mono" :class="kindBadgeClass(asItem(row).source_kind)">
          {{ kindLabel(asItem(row).source_kind) }}
        </span>
      </template>

      <template #cell-schedule_expr="{ row }">{{ asItem(row).schedule_expr }}</template>

      <template #cell-hostname="{ row }">
        {{ asItem(row).hostname ?? 'Workspace' }}
      </template>

      <template #cell-enabled="{ row }">
        <span class="badge font-mono" :class="asItem(row).enabled ? 'badge-emerald' : 'badge-neutral'">
          {{ asItem(row).enabled ? 'Enabled' : 'Paused' }}
        </span>
      </template>

      <template #cell-next_run_at="{ row }">
        <span :title="formatUtcTimestamp(asItem(row).next_run_at)">
          {{ formatRelativeTime(asItem(row).next_run_at) }}
        </span>
      </template>

      <template #cell-last_status="{ row }">
        <div class="last-run-cell">
          <StatusDot
            :status="resolveLastStatusTone(asItem(row).last_status)"
            :label="asItem(row).last_status ? capitalizeLabel(asItem(row).last_status) : 'Never'"
          />
          <span v-if="asItem(row).last_run_at" class="sub-copy font-mono">
            {{ formatRelativeTime(asItem(row).last_run_at) }}
          </span>
        </div>
      </template>

      <template #cell-actions="{ row }">
        <div class="row-actions">
          <button
            v-if="canToggleItem(asItem(row)) && asItem(row).enabled"
            type="button"
            class="btn btn-secondary btn-xs"
            :data-testid="`schedule-pause-${asItem(row).id}`"
            :disabled="isRowBusy(asItem(row))"
            @click="runDirectAction(asItem(row), SCHEDULE_MATRIX_ACTION.PAUSE)"
          >
            Pause
          </button>
          <button
            v-if="canToggleItem(asItem(row)) && !asItem(row).enabled"
            type="button"
            class="btn btn-secondary btn-xs"
            :data-testid="`schedule-resume-${asItem(row).id}`"
            :disabled="isRowBusy(asItem(row))"
            @click="runDirectAction(asItem(row), SCHEDULE_MATRIX_ACTION.RESUME)"
          >
            Resume
          </button>
          <button
            v-if="canTriggerItem(asItem(row))"
            type="button"
            class="btn btn-primary btn-xs"
            :data-testid="`schedule-trigger-${asItem(row).id}`"
            :disabled="isRowBusy(asItem(row))"
            @click="runDirectAction(asItem(row), SCHEDULE_MATRIX_ACTION.TRIGGER)"
          >
            Trigger Now
          </button>
          <router-link :to="resolveDeepLink(asItem(row))" class="btn btn-ghost btn-xs">
            <span>Inspect</span>
            <BaseIcon name="arrow-right" :size="12" />
          </router-link>
        </div>
      </template>

      <template #mobile-card="{ row }">
        <div class="m-head">
          <span class="font-semibold truncate">{{ asItem(row).name }}</span>
          <span class="badge font-mono" :class="kindBadgeClass(asItem(row).source_kind)">
            {{ kindLabel(asItem(row).source_kind) }}
          </span>
        </div>
        <div class="sub-copy font-mono">
          {{ asItem(row).schedule_expr }} · {{ asItem(row).hostname ?? 'Workspace' }}
        </div>
        <div class="m-foot">
          <StatusDot
            :status="resolveLastStatusTone(asItem(row).last_status)"
            :label="asItem(row).last_status ? capitalizeLabel(asItem(row).last_status) : 'Never'"
          />
          <div class="row-actions">
            <button
              v-if="canToggleItem(asItem(row)) && asItem(row).enabled"
              type="button"
              class="btn btn-secondary btn-xs"
              :data-testid="`schedule-mobile-pause-${asItem(row).id}`"
              :disabled="isRowBusy(asItem(row))"
              @click="runDirectAction(asItem(row), SCHEDULE_MATRIX_ACTION.PAUSE)"
            >
              Pause
            </button>
            <button
              v-if="canToggleItem(asItem(row)) && !asItem(row).enabled"
              type="button"
              class="btn btn-secondary btn-xs"
              :data-testid="`schedule-mobile-resume-${asItem(row).id}`"
              :disabled="isRowBusy(asItem(row))"
              @click="runDirectAction(asItem(row), SCHEDULE_MATRIX_ACTION.RESUME)"
            >
              Resume
            </button>
            <button
              v-if="canTriggerItem(asItem(row))"
              type="button"
              class="btn btn-primary btn-xs"
              :data-testid="`schedule-mobile-trigger-${asItem(row).id}`"
              :disabled="isRowBusy(asItem(row))"
              @click="runDirectAction(asItem(row), SCHEDULE_MATRIX_ACTION.TRIGGER)"
            >
              Trigger Now
            </button>
            <router-link :to="resolveDeepLink(asItem(row))" class="btn btn-secondary btn-xs">Open</router-link>
          </div>
        </div>
      </template>
    </OperationalTable>

    <div v-if="pendingGov" class="card gov-confirm-card" data-testid="schedule-gov-confirm-card">
      <div class="m-head">
        <strong>Confirm Governed Action · {{ pendingGov.summary }}</strong>
        <button type="button" class="btn btn-ghost btn-xs" :disabled="govSubmitting" @click="pendingGov = null; govApprovalId = ''">
          Cancel
        </button>
      </div>
      <FourEyesApprovalBar
        v-model="govApprovalId"
        :action-kind="pendingGov.actionKind"
        :target-id="pendingGov.targetId"
        :target-label="pendingGov.item.name"
        :payload="pendingGov.payload"
        input-test-id="schedule-gov-approval-input"
        mandatory
        :disabled="govSubmitting"
      />
      <div class="gov-actions">
        <button
          type="button"
          class="btn btn-primary btn-xs"
          data-testid="schedule-gov-confirm-btn"
          :disabled="govSubmitting"
          @click="confirmGovernedAction"
        >
          <span v-if="govSubmitting" class="spinner" aria-hidden="true" />
          <span>Confirm {{ capitalizeLabel(pendingGov.action) }}</span>
        </button>
      </div>
    </div>
  </div>
</template>

<style scoped>
.schedule-matrix-tab { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.warn-banner { display: flex; align-items: center; gap: 8px; padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); font-size: var(--text-caption); }
.notice-banner { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 10px 14px; border-radius: var(--rounded-lg); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.cell-col { display: flex; flex-direction: column; gap: 2px; max-width: 320px; min-width: 0; }
.last-run-cell { display: flex; flex-direction: column; gap: 2px; }
.row-actions { display: inline-flex; align-items: center; justify-content: flex-end; gap: 6px; flex-wrap: wrap; }
.gov-confirm-card { padding: 14px; display: flex; flex-direction: column; gap: 10px; }
.gov-actions { display: flex; justify-content: flex-end; gap: 8px; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.m-head, .m-foot { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
@media (max-width: 767.98px) {
  .schedule-filter-chips { flex-wrap: wrap; }
  .schedule-filter-chip { min-height: 44px; padding: 0 12px; }
}
</style>
