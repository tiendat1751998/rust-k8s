<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, onUnmounted, ref, watch } from 'vue';
import { APPROVAL_UUID_REGEX } from '@/api/approvals';
import {
  ACTION_DEPLOY_APP_DELETE,
  DEPLOY_APP_STATUS,
  DEPLOY_BUILD_KIND,
  buildDeployAppDeleteApprovalPayload,
  buildDeployWebhookUrl,
  deleteDeployApp,
  deployBuildKindBadgeClass,
  deployBuildKindLabel,
  deployStatusBadgeClass,
  isActiveDeployReleaseStatus,
  isPrivilegedDeployConfig,
  listDeployApps,
  triggerDeployApp,
  type DeployAppDto,
  type DeployBuildKind,
} from '@/api/deployApps';
import { listClusters, type ClusterSummaryDto, type HostSummaryDto } from '@/api/hosts';
import { CAPABILITY, RESOURCE_KIND, type PermissionTarget } from '@/api/iam';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CompactSummaryStrip, { type SummaryStripItem } from '@/components/common/CompactSummaryStrip.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import DeployAppModal from '@/components/automation/DeployAppModal.vue';
import DeployAppDetailDrawer from '@/components/automation/DeployAppDetailDrawer.vue';
import { capitalizeLabel, formatRelativeTime, isAbortError } from '@/utils/format';

const props = defineProps<{
  hosts: HostSummaryDto[];
  isAdmin: boolean;
  isOperatorOrHigher: boolean;
  workspaceId: string;
}>();

const auth = useAuthStore();
const appStore = useAppStore();

const canReadClusters = computed<boolean>(() => auth.can(CAPABILITY.K8S_READ));
const canCreateDeployApp = computed<boolean>(() => auth.can(CAPABILITY.DEPLOY_WRITE));

function deployAppTarget(app: DeployAppDto): PermissionTarget {
  return {
    resourceKind: RESOURCE_KIND.DEPLOY_APP,
    resourceId: app.id,
    nodeId: app.node_id ?? null,
    clusterId: app.cluster_id ?? null,
  };
}

function canWriteDeployApp(app: DeployAppDto): boolean {
  return auth.can(CAPABILITY.DEPLOY_WRITE, deployAppTarget(app));
}

function canDeleteDeployApp(app: DeployAppDto): boolean {
  return props.isAdmin && canWriteDeployApp(app);
}

function canTriggerDeployApp(app: DeployAppDto): boolean {
  return auth.can(CAPABILITY.DEPLOY_TRIGGER, deployAppTarget(app));
}

const apps = ref<DeployAppDto[]>([]);
const clusters = ref<ClusterSummaryDto[]>([]);
const loading = ref(true);
const busyId = ref<string | null>(null);
const errorMessage = ref<string | null>(null);
const actionNotice = ref<string | null>(null);
const search = ref('');
const kindFilter = ref<'all' | DeployBuildKind>('all');

const modalOpen = ref(false);
const editingApp = ref<DeployAppDto | null>(null);
const detailApp = ref<DeployAppDto | null>(null);
const deleteTarget = ref<DeployAppDto | null>(null);
const deleteApprovalId = ref('');
const deleteTeardownRuntime = ref(false);
const deleteRemoveNginxVhost = ref(false);

// One-time webhook secret shown right after creation or rotation — wiped on dismiss/switch/unmount.
const webhookSecretOnce = ref<{ appId: string; appName: string; workspaceId: string; secret: string } | null>(null);

let loadController: AbortController | null = null;
let mutateController: AbortController | null = null;
let loadEpoch = 0;
let mutateEpoch = 0;
let awaitingStepUp = false;

function stripWebhookSecret(app: DeployAppDto): DeployAppDto {
  const { webhook_secret: _drop, ...sanitized } = app;
  return sanitized;
}

function abortAllAsync(): void {
  loadEpoch += 1;
  mutateEpoch += 1;
  loadController?.abort();
  loadController = null;
  mutateController?.abort();
  mutateController = null;
  loading.value = false;
  busyId.value = null;
  if (awaitingStepUp) {
    awaitingStepUp = false;
    appStore.cancelStepUp();
  }
}

const asApp = (row: Record<string, unknown>): DeployAppDto => row as unknown as DeployAppDto;
const hostMap = computed(() => new Map(props.hosts.map((h) => [h.id, h.hostname])));
const clusterMap = computed(() => new Map(clusters.value.map((c) => [c.id, c.name])));
const originUrl = computed(() =>
  typeof window !== 'undefined' && window.location?.origin ? window.location.origin : '',
);

const BUILD_KIND_FILTERS: readonly { value: 'all' | DeployBuildKind; label: string }[] = [
  { value: 'all', label: 'All' },
  { value: DEPLOY_BUILD_KIND.DOCKERFILE, label: 'Dockerfile' },
  { value: DEPLOY_BUILD_KIND.COMPOSE, label: 'Compose' },
  { value: DEPLOY_BUILD_KIND.K8S_MANIFEST, label: 'K8s' },
];

const columns: TableColumn[] = [
  { key: 'name', label: 'Application' },
  { key: 'build_kind', label: 'Build Kind' },
  { key: 'target', label: 'Target' },
  { key: 'repo', label: 'Repository & Branch' },
  { key: 'status', label: 'Last Status' },
  { key: 'commit', label: 'Commit', mono: true },
  { key: 'deployed', label: 'Last Deployed', mono: true },
  { key: 'actions', label: 'Actions', align: 'right' },
];

const filteredApps = computed(() => {
  const q = search.value.trim().toLowerCase();
  return apps.value.filter((a) => {
    if (kindFilter.value !== 'all' && a.build_kind !== kindFilter.value) return false;
    return !q || a.name.toLowerCase().includes(q) || a.slug.toLowerCase().includes(q) || a.repo_url.toLowerCase().includes(q);
  });
});

const summaryItems = computed<SummaryStripItem[]>(() => {
  const total = apps.value.length;
  const succeeded = apps.value.filter((a) => a.last_status === DEPLOY_APP_STATUS.SUCCEEDED).length;
  const active = apps.value.filter((a) => isActiveDeployReleaseStatus(a.last_status)).length;
  const autoCount = apps.value.filter((a) => a.auto_deploy).length;
  return [
    { key: 'total', label: 'Deploy Apps', value: total, tone: 'neutral', icon: 'layers' },
    { key: 'ok', label: 'Succeeded', value: `${succeeded} / ${total}`, tone: succeeded > 0 ? 'success' : 'neutral', icon: 'check-circle' },
    { key: 'active', label: 'Deploying', value: active, tone: active > 0 ? 'warning' : 'neutral', icon: 'activity' },
    { key: 'auto', label: 'Auto-Deploy', value: autoCount, tone: 'neutral', icon: 'webhook' },
  ];
});

const bannerWebhookUrl = computed(() =>
  webhookSecretOnce.value
    ? buildDeployWebhookUrl(originUrl.value, webhookSecretOnce.value.workspaceId, webhookSecretOnce.value.appId)
    : '',
);

function targetLabel(app: DeployAppDto): string {
  if (app.build_kind === DEPLOY_BUILD_KIND.K8S_MANIFEST) {
    const cl = app.cluster_id ? clusterMap.value.get(app.cluster_id) ?? app.cluster_id.slice(0, 8) : '--';
    return `${cl} / ${app.k8s_namespace ?? 'default'}`;
  }
  return app.node_id ? hostMap.value.get(app.node_id) ?? app.node_id.slice(0, 8) : '--';
}

function wipeOneTimeSecret(): void {
  webhookSecretOnce.value = null;
}

async function refreshAll(): Promise<void> {
  loadEpoch += 1;
  const myEpoch = loadEpoch;
  const reqWs = props.workspaceId;
  loadController?.abort();
  const ctrl = new AbortController();
  loadController = ctrl;
  loading.value = true;
  errorMessage.value = null;
  try {
    const [appRes, clRes] = await Promise.all([
      listDeployApps({ limit: 100 }, ctrl.signal),
      canReadClusters.value
        ? listClusters(100, ctrl.signal).catch(() => null)
        : Promise.resolve(null),
    ]);
    if (myEpoch !== loadEpoch || ctrl.signal.aborted || props.workspaceId !== reqWs) return;
    apps.value = Array.isArray(appRes.data) ? appRes.data : [];
    if (clRes?.data) clusters.value = clRes.data;
    if (detailApp.value) {
      detailApp.value = apps.value.find((a) => a.id === detailApp.value?.id) ?? detailApp.value;
    }
  } catch (err) {
    if (isAbortError(err) || myEpoch !== loadEpoch || props.workspaceId !== reqWs) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to load Git deploy apps.';
  } finally {
    if (myEpoch === loadEpoch) loading.value = false;
  }
}

function handleAppSaved(saved: DeployAppDto): void {
  modalOpen.value = false;
  editingApp.value = null;
  const sanitized = stripWebhookSecret(saved);
  const exists = apps.value.some((a) => a.id === sanitized.id);
  apps.value = exists ? apps.value.map((a) => (a.id === sanitized.id ? sanitized : a)) : [sanitized, ...apps.value];
  if (detailApp.value?.id === sanitized.id) detailApp.value = sanitized;
  if (saved.webhook_secret) {
    webhookSecretOnce.value = {
      appId: sanitized.id,
      appName: sanitized.name,
      workspaceId: sanitized.workspace_id || props.workspaceId,
      secret: saved.webhook_secret,
    };
  }
  actionNotice.value = exists ? `Updated deploy app "${sanitized.name}".` : `Created deploy app "${sanitized.name}".`;
}

function handleDrawerUpdated(updated: DeployAppDto): void {
  const sanitized = stripWebhookSecret(updated);
  apps.value = apps.value.map((a) => (a.id === sanitized.id ? sanitized : a));
  if (detailApp.value?.id === sanitized.id) detailApp.value = sanitized;
}

async function handleQuickDeploy(app: DeployAppDto): Promise<void> {
  if (!canTriggerDeployApp(app) || busyId.value) return;
  if (isPrivilegedDeployConfig(app) || app.require_approval) {
    detailApp.value = app;
    return;
  }
  const reqWs = props.workspaceId;
  mutateEpoch += 1;
  const myEpoch = mutateEpoch;
  loadController?.abort();
  mutateController?.abort();
  const ctrl = new AbortController();
  mutateController = ctrl;
  busyId.value = app.id;
  errorMessage.value = null;
  try {
    const res = await triggerDeployApp(app.id, {}, undefined, { signal: ctrl.signal });
    if (myEpoch !== mutateEpoch || ctrl.signal.aborted || props.workspaceId !== reqWs) return;
    actionNotice.value = `Queued release #${res.data.release_number} for "${app.name}".`;
    detailApp.value = app;
    void refreshAll();
  } catch (err) {
    if (isAbortError(err) || myEpoch !== mutateEpoch || props.workspaceId !== reqWs) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to trigger deploy.';
  } finally {
    if (myEpoch === mutateEpoch) busyId.value = null;
  }
}

function openDeleteAppConfirm(app: DeployAppDto): void {
  if (!canDeleteDeployApp(app) || busyId.value) return;
  deleteTarget.value = app;
  deleteApprovalId.value = '';
  deleteTeardownRuntime.value = false;
  deleteRemoveNginxVhost.value = false;
  errorMessage.value = null;
}

function closeDeleteAppConfirm(): void {
  deleteTarget.value = null;
  deleteApprovalId.value = '';
  deleteTeardownRuntime.value = false;
  deleteRemoveNginxVhost.value = false;
}

async function handleDeleteApp(app: DeployAppDto): Promise<void> {
  if (!canDeleteDeployApp(app) || busyId.value) return;
  if (deleteTarget.value?.id !== app.id) {
    openDeleteAppConfirm(app);
    return;
  }
  if (!auth.canBypassFourEyes && !APPROVAL_UUID_REGEX.test(deleteApprovalId.value.trim())) {
    errorMessage.value = 'Approved 4-Eyes ticket UUID is required to delete this deploy app.';
    return;
  }
  const reqWs = props.workspaceId;
  mutateEpoch += 1;
  const myEpoch = mutateEpoch;
  loadController?.abort();
  mutateController?.abort();
  const ctrl = new AbortController();
  mutateController = ctrl;
  busyId.value = app.id;
  errorMessage.value = null;
  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await appStore.requestStepUp({
        actionSummary: `Delete Deploy App (${app.slug})`,
        resourceId: app.id,
        action: ACTION_DEPLOY_APP_DELETE,
        targetId: app.id,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken || myEpoch !== mutateEpoch || ctrl.signal.aborted || props.workspaceId !== reqWs) return;
    const teardown = deleteTeardownRuntime.value;
    const removeVhost = teardown && deleteRemoveNginxVhost.value;
    const res = await deleteDeployApp(app.id, stepUpToken, {
      approvalRequestId: deleteApprovalId.value.trim() || undefined,
      teardownRuntime: teardown,
      removeNginxVhost: removeVhost,
      signal: ctrl.signal,
    });
    if (myEpoch !== mutateEpoch || ctrl.signal.aborted || props.workspaceId !== reqWs) return;
    apps.value = apps.value.filter((a) => a.id !== app.id);
    if (detailApp.value?.id === app.id) detailApp.value = null;
    closeDeleteAppConfirm();
    const td = res.data?.teardown ?? null;
    const warnings = td?.warnings ?? [];
    const warnSuffix = warnings.length > 0 ? ` (warnings: ${warnings.join('; ')})` : '';
    const ctrInfo =
      td && typeof td.removed_containers === 'number'
        ? ` — removed ${td.removed_containers} container(s)${td.removed_nginx_vhost ? ' + Nginx vhost' : ''}`
        : removeVhost
          ? ' + Nginx vhost'
          : '';
    actionNotice.value = teardown
      ? `Deleted deploy app "${app.name}" and tore down host runtime${ctrInfo}${warnSuffix}.`
      : `Deleted deploy app "${app.name}".`;
  } catch (err) {
    if (isAbortError(err) || myEpoch !== mutateEpoch || props.workspaceId !== reqWs) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to delete deploy app.';
  } finally {
    if (myEpoch === mutateEpoch) busyId.value = null;
  }
}

watch(
  () => props.workspaceId,
  (nextWs, prevWs) => {
    if (!nextWs || nextWs === prevWs) return;
    abortAllAsync();
    wipeOneTimeSecret();
    detailApp.value = null;
    modalOpen.value = false;
    deleteTarget.value = null;
    deleteApprovalId.value = '';
    apps.value = [];
    void refreshAll();
  },
);

onMounted(() => void refreshAll());
onBeforeUnmount(() => {
  abortAllAsync();
  wipeOneTimeSecret();
});
onUnmounted(() => {
  abortAllAsync();
  wipeOneTimeSecret();
});

defineExpose({ refreshAll });
</script>

<template>
  <div class="panel-stack">
    <CompactSummaryStrip :items="summaryItems" />

    <div v-if="webhookSecretOnce" class="webhook-secret-banner" role="status" data-testid="webhook-secret-once-banner">
      <div class="banner-head">
        <strong>One-Time Webhook Secret Created for {{ webhookSecretOnce.appName }}</strong>
        <button type="button" class="btn btn-ghost btn-xs" data-testid="dismiss-webhook-secret-btn" @click="wipeOneTimeSecret">Dismiss</button>
      </div>
      <div class="banner-row">
        <span class="field-label">Webhook URL</span>
        <code class="font-mono banner-code">{{ bannerWebhookUrl }}</code>
        <CopyButton :value="bannerWebhookUrl" label="Copy URL" size="xs" />
      </div>
      <div class="banner-row">
        <span class="field-label">Secret (Shown Once)</span>
        <code class="font-mono banner-code">{{ webhookSecretOnce.secret }}</code>
        <CopyButton :value="webhookSecretOnce.secret" label="Copy Secret" size="xs" />
      </div>
    </div>

    <div v-if="actionNotice" class="notice-banner" role="status">
      <span>{{ actionNotice }}</span>
      <button type="button" class="btn btn-ghost btn-xs" @click="actionNotice = null">Dismiss</button>
    </div>

    <div v-if="errorMessage" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" />
      <span class="err-copy">{{ errorMessage }}</span>
      <button type="button" class="btn btn-secondary btn-xs" @click="refreshAll">Retry</button>
    </div>

    <div v-if="deleteTarget" class="card delete-confirm-card" data-testid="deploy-delete-confirm-card">
      <div class="banner-head">
        <strong>Confirm Deletion of "{{ deleteTarget.name }}" ({{ deleteTarget.slug }})</strong>
        <button type="button" class="btn btn-ghost btn-xs" :disabled="busyId === deleteTarget.id" @click="closeDeleteAppConfirm">Cancel</button>
      </div>
      <div v-if="deleteTarget.build_kind !== DEPLOY_BUILD_KIND.K8S_MANIFEST" class="teardown-checks">
        <label class="teardown-check">
          <input
            v-model="deleteTeardownRuntime"
            type="checkbox"
            data-testid="deploy-delete-teardown-checkbox"
            :disabled="busyId === deleteTarget.id"
          />
          <span>Also stop &amp; remove host containers/stack (<code>teardown_runtime</code>)</span>
        </label>
        <label class="teardown-check">
          <input
            v-model="deleteRemoveNginxVhost"
            type="checkbox"
            data-testid="deploy-delete-remove-nginx-checkbox"
            :disabled="busyId === deleteTarget.id || !deleteTeardownRuntime"
          />
          <span>Remove managed Nginx vhost (<code>remove_nginx_vhost</code>)</span>
        </label>
      </div>
      <FourEyesApprovalBar
        v-model="deleteApprovalId"
        :action-kind="ACTION_DEPLOY_APP_DELETE"
        :target-id="deleteTarget.id"
        :payload="buildDeployAppDeleteApprovalPayload(deleteTarget.id, { teardownRuntime: deleteTeardownRuntime, removeNginxVhost: deleteTeardownRuntime && deleteRemoveNginxVhost })"
        input-test-id="deploy-delete-approval-input"
        mandatory
        :disabled="busyId === deleteTarget.id"
      />
      <div class="row-actions">
        <button type="button" class="btn btn-danger btn-xs" data-testid="deploy-delete-confirm-btn" :disabled="busyId === deleteTarget.id" @click="handleDeleteApp(deleteTarget)">
          Confirm Delete
        </button>
      </div>
    </div>

    <FilterToolbar v-model:search="search" search-placeholder="Search deploy apps, slugs, or repositories...">
      <template #filters>
        <div class="segmented-control" role="group" aria-label="Build kind filter">
          <button
            v-for="opt in BUILD_KIND_FILTERS"
            :key="opt.value"
            type="button"
            class="segmented-btn"
            :class="{ 'is-active': kindFilter === opt.value }"
            @click="kindFilter = opt.value"
          >
            {{ opt.label }}
          </button>
        </div>
        <button
          v-if="canCreateDeployApp"
          type="button"
          class="btn btn-primary btn-sm"
          data-testid="new-deploy-app-btn"
          @click="editingApp = null; modalOpen = true"
        >
          <BaseIcon name="plus" :size="14" /><span>New Deploy App</span>
        </button>
      </template>
    </FilterToolbar>

    <OperationalTable
      :columns="columns"
      :rows="(filteredApps as unknown as Record<string, unknown>[])"
      :loading="loading"
      :error="errorMessage"
      @retry="refreshAll"
    >
      <template #empty>
        <EmptyState
          icon="layers"
          title="No Git Deploy applications yet"
          description="Connect an HTTPS Git repository to build and deploy Dockerfiles, Compose stacks, or K8s manifests."
        >
          <template v-if="canCreateDeployApp" #actions>
            <button type="button" class="btn btn-primary btn-sm" @click="editingApp = null; modalOpen = true">
              + New Deploy App
            </button>
          </template>
        </EmptyState>
      </template>

      <template #cell-name="{ row }">
        <div class="cell-col">
          <span class="font-semibold">{{ asApp(row).name }}</span>
          <span class="sub-copy font-mono">{{ asApp(row).slug }}</span>
        </div>
      </template>
      <template #cell-build_kind="{ row }">
        <div class="cell-col">
          <span class="badge compact-badge" :class="deployBuildKindBadgeClass(asApp(row).build_kind)">
            {{ deployBuildKindLabel(asApp(row).build_kind) }}
          </span>
        </div>
      </template>
      <template #cell-target="{ row }">
        <span class="font-mono">{{ targetLabel(asApp(row)) }}</span>
      </template>
      <template #cell-repo="{ row }">
        <div class="cell-col">
          <span class="repo-url font-mono">{{ asApp(row).repo_url }}</span>
          <span class="sub-copy font-mono">branch: {{ asApp(row).branch }}</span>
        </div>
      </template>
      <template #cell-status="{ row }">
        <div class="cell-col">
          <span class="badge compact-badge" :class="deployStatusBadgeClass(asApp(row).last_status)">
            {{ capitalizeLabel(asApp(row).last_status) }}
          </span>
        </div>
      </template>
      <template #cell-commit="{ row }">
        {{ asApp(row).last_commit_sha ? asApp(row).last_commit_sha!.slice(0, 8) : '--' }}
      </template>
      <template #cell-deployed="{ row }">
        {{ formatRelativeTime(asApp(row).last_deployed_at) }}
      </template>
      <template #cell-actions="{ row }">
        <div class="row-actions">
          <button v-if="canTriggerDeployApp(asApp(row))" type="button" class="btn btn-primary btn-xs" :disabled="busyId === asApp(row).id" @click="handleQuickDeploy(asApp(row))">
            Deploy
          </button>
          <button type="button" class="btn btn-secondary btn-xs" :data-testid="`inspect-deploy-app-${asApp(row).id}`" @click="detailApp = asApp(row)">
            Inspect / Logs
          </button>
          <button v-if="canWriteDeployApp(asApp(row))" type="button" class="btn btn-secondary btn-xs" @click="editingApp = asApp(row); modalOpen = true">
            Edit
          </button>
          <button v-if="canDeleteDeployApp(asApp(row))" type="button" class="btn btn-danger btn-xs" :data-testid="`delete-deploy-app-${asApp(row).id}`" :disabled="busyId === asApp(row).id" @click="handleDeleteApp(asApp(row))">
            Delete
          </button>
        </div>
      </template>
    </OperationalTable>

    <DeployAppModal
      :open="modalOpen"
      :app="editingApp"
      :hosts="hosts"
      :clusters="clusters"
      @close="modalOpen = false; editingApp = null"
      @saved="handleAppSaved"
    />

    <DeployAppDetailDrawer
      :open="Boolean(detailApp)"
      :app="detailApp"
      :workspace-id="workspaceId"
      :is-admin="isAdmin"
      :is-operator-or-higher="isOperatorOrHigher"
      @close="detailApp = null"
      @updated="handleDrawerUpdated"
    />
  </div>
</template>

<style scoped>
.panel-stack { display: flex; flex-direction: column; gap: 16px; min-width: 0; }
.webhook-secret-banner { display: flex; flex-direction: column; gap: 8px; padding: 14px 16px; border-radius: var(--rounded-lg); background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); }
.banner-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.banner-row { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.banner-code { font-size: 12px; color: var(--text-primary); word-break: break-all; }
.delete-confirm-card { padding: 14px; display: flex; flex-direction: column; gap: 10px; }
.teardown-checks { display: flex; flex-direction: column; gap: 6px; padding: 8px 10px; border-radius: var(--rounded-md); background-color: var(--surface-1); border: 1px solid var(--color-border-subtle); }
.teardown-check { display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-caption); color: var(--text-primary); cursor: pointer; }
.notice-banner { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 12px 16px; border-radius: var(--rounded-lg); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.err-copy { flex: 1; }
.cell-col { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.repo-url { max-width: 240px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.compact-badge { align-self: flex-start; width: fit-content; }
.row-actions { display: inline-flex; align-items: center; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
</style>
