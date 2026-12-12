<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import { APPROVAL_UUID_REGEX } from '@/api/approvals';
import type { HostSummaryDto } from '@/api/hosts';
import { CAPABILITY, RESOURCE_KIND } from '@/api/iam';
import {
  ACTION_HOST_NGINX_MUTATE,
  NGINX_CERT_HEALTH,
  NGINX_LAYOUT,
  NGINX_STORED_REVISION_KIND,
  buildNginxDeleteApprovalPayload,
  buildNginxRollbackApprovalPayload,
  deleteHostNginxVhost,
  extractNginxTestFailure,
  getHostNginxRevision,
  inspectHostNginx,
  listHostNginxRevisions,
  rollbackHostNginxRevision,
  type HostNginxSnapshot,
  type IssueNginxTlsCertResult,
  type NginxCertStatusDto,
  type NginxConfigTestFailedDetails,
  type NginxRevisionDetailDto,
  type NginxRevisionSummaryDto,
  type NginxVhostApplyResponse,
  type NginxVhostSummaryDto,
} from '@/api/sysops';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import HostCertbotModal from '@/components/hosts/sysops/HostCertbotModal.vue';
import HostNginxVhostModal from '@/components/hosts/sysops/HostNginxVhostModal.vue';
import HostNginxTrafficPanel from '@/components/hosts/sysops/HostNginxTrafficPanel.vue';
import { formatCertDaysRemaining, formatUtcTimestamp, isAbortError, truncateDigest } from '@/utils/format';

const NGINX_PANEL_MODE = {
  CONFIG: 'config',
  TRAFFIC: 'traffic',
} as const;
type NginxPanelMode = (typeof NGINX_PANEL_MODE)[keyof typeof NGINX_PANEL_MODE];

const props = defineProps<{
  host: HostSummaryDto | null;
  isAdmin: boolean;
  workspaceId: string;
}>();

const app = useAppStore();
const auth = useAuthStore();

const loading = ref(false);
const panelMode = ref<NginxPanelMode>(NGINX_PANEL_MODE.CONFIG);
const trafficRef = ref<InstanceType<typeof HostNginxTrafficPanel> | null>(null);
const canReadNginxTraffic = computed<boolean>(() =>
  props.host
    ? auth.can(CAPABILITY.NGINX_READ, {
        resourceKind: RESOURCE_KIND.NODE,
        resourceId: props.host.id,
        nodeId: props.host.id,
        clusterId: props.host.cluster_id ?? null,
      })
    : auth.can(CAPABILITY.NGINX_READ),
);
watch(canReadNginxTraffic, (allowed) => {
  if (!allowed && panelMode.value === NGINX_PANEL_MODE.TRAFFIC) {
    panelMode.value = NGINX_PANEL_MODE.CONFIG;
  }
});
const revisionsLoading = ref(false);
const detailLoading = ref(false);
const submitting = ref(false);
const errorMessage = ref<string | null>(null);
const actionNotice = ref<string | null>(null);
const snapshot = ref<HostNginxSnapshot | null>(null);

const editorOpen = ref(false);
const editingVhost = ref<NginxVhostSummaryDto | null>(null);
const certbotOpen = ref(false);

const historyFilterVhost = ref<string | null>(null);
const revisions = ref<NginxRevisionSummaryDto[]>([]);
const revisionsError = ref<string | null>(null);
const inspectedRevision = ref<NginxRevisionDetailDto | null>(null);

const deleteTarget = ref<NginxVhostSummaryDto | null>(null);
const rollbackTarget = ref<NginxRevisionSummaryDto | null>(null);
const confirmApprovalId = ref('');
const confirmError = ref<string | null>(null);
const confirmTestFailed = ref<NginxConfigTestFailedDetails | null>(null);

let inspectController: AbortController | null = null;
let revisionsController: AbortController | null = null;
let detailController: AbortController | null = null;
let mutateController: AbortController | null = null;
let awaitingStepUp = false;

const confirmPayload = computed<Record<string, unknown> | null>(() => {
  if (!props.host) return null;
  if (deleteTarget.value) {
    return buildNginxDeleteApprovalPayload(
      props.host.id,
      deleteTarget.value.name,
      deleteTarget.value.layout,
      deleteTarget.value.sha256,
    );
  }
  if (rollbackTarget.value) {
    return buildNginxRollbackApprovalPayload(props.host.id, {
      revisionId: rollbackTarget.value.id,
      vhostName: rollbackTarget.value.vhost_name,
      layout: rollbackTarget.value.layout,
      contentSha256: rollbackTarget.value.content_sha256,
    });
  }
  return null;
});

const canConfirmMutation = computed(() =>
  Boolean(props.host && (deleteTarget.value || rollbackTarget.value) && !submitting.value) &&
  (auth.canBypassFourEyes || APPROVAL_UUID_REGEX.test(confirmApprovalId.value.trim())),
);

function worstCert(certs: NginxCertStatusDto[]): NginxCertStatusDto | null {
  if (!certs?.length) return null;
  const rank = (s: NginxCertStatusDto['status']): number => {
    if (s === NGINX_CERT_HEALTH.EXPIRED || s === NGINX_CERT_HEALTH.INVALID || s === NGINX_CERT_HEALTH.MISSING) return 0;
    if (s === NGINX_CERT_HEALTH.CRITICAL) return 1;
    if (s === NGINX_CERT_HEALTH.EXPIRING_SOON) return 2;
    return 3;
  };
  return [...certs].sort((a, b) => rank(a.status) - rank(b.status))[0] ?? null;
}

function certBadgeClass(cert: NginxCertStatusDto): string {
  if (cert.status === NGINX_CERT_HEALTH.OK) return 'badge-emerald';
  if (cert.status === NGINX_CERT_HEALTH.EXPIRING_SOON) return 'badge-amber';
  return 'badge-rose';
}

function certLabel(cert: NginxCertStatusDto): string {
  if (cert.status === NGINX_CERT_HEALTH.MISSING) return 'Cert Missing';
  if (cert.status === NGINX_CERT_HEALTH.INVALID) return 'Cert Invalid';
  return cert.days_remaining !== null && cert.days_remaining !== undefined
    ? formatCertDaysRemaining(cert.days_remaining)
    : cert.status;
}

function canRollbackRevision(rev: NginxRevisionSummaryDto): boolean {
  return rev.change_kind !== NGINX_STORED_REVISION_KIND.DELETE && rev.content_bytes > 0;
}

function cancelStepUpIfWaiting(): void {
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
}

function abortAll(): void {
  inspectController?.abort();
  inspectController = null;
  revisionsController?.abort();
  revisionsController = null;
  detailController?.abort();
  detailController = null;
  mutateController?.abort();
  mutateController = null;
  loading.value = false;
  revisionsLoading.value = false;
  detailLoading.value = false;
  submitting.value = false;
  cancelStepUpIfWaiting();
}

async function loadRevisions(vhostName?: string | null): Promise<void> {
  revisionsController?.abort();
  revisionsController = null;
  if (!props.host) {
    revisions.value = [];
    revisionsLoading.value = false;
    return;
  }
  const hostId = props.host.id;
  const ctrl = new AbortController();
  revisionsController = ctrl;
  revisionsLoading.value = true;
  revisionsError.value = null;
  try {
    const res = await listHostNginxRevisions(hostId, { vhost_name: vhostName ?? undefined, limit: 30 }, ctrl.signal);
    if (revisionsController !== ctrl || ctrl.signal.aborted || props.host?.id !== hostId) return;
    revisions.value = Array.isArray(res.data) ? res.data : [];
  } catch (err) {
    if (isAbortError(err) || revisionsController !== ctrl) return;
    revisionsError.value = err instanceof Error ? err.message : 'Failed to load Nginx revision history.';
  } finally {
    if (revisionsController === ctrl) {
      revisionsController = null;
      revisionsLoading.value = false;
    }
  }
}

async function refresh(): Promise<void> {
  inspectController?.abort();
  inspectController = null;
  if (!props.host) {
    snapshot.value = null;
    loading.value = false;
    errorMessage.value = null;
    return;
  }
  if (!props.host.tunnel_connected) {
    snapshot.value = null;
    loading.value = false;
    errorMessage.value = 'Agent tunnel is disconnected — Nginx inspection requires an active tunnel.';
    return;
  }
  const hostId = props.host.id;
  const ctrl = new AbortController();
  inspectController = ctrl;
  loading.value = true;
  errorMessage.value = null;
  void loadRevisions(historyFilterVhost.value);
  try {
    const res = await inspectHostNginx(hostId, ctrl.signal);
    if (inspectController !== ctrl || ctrl.signal.aborted || props.host?.id !== hostId) return;
    snapshot.value = res.data;
  } catch (err) {
    if (isAbortError(err) || inspectController !== ctrl) return;
    snapshot.value = null;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to inspect Nginx proxy state.';
  } finally {
    if (inspectController === ctrl) {
      inspectController = null;
      loading.value = false;
    }
  }
}

function openCreateVhost(): void {
  if (!props.isAdmin || submitting.value) return;
  editingVhost.value = null;
  editorOpen.value = true;
}

function openEditVhost(vhost: NginxVhostSummaryDto): void {
  if (!props.isAdmin || submitting.value) return;
  editingVhost.value = vhost;
  editorOpen.value = true;
}

function openHistoryForVhost(vhostName: string | null): void {
  historyFilterVhost.value = vhostName;
  inspectedRevision.value = null;
  void loadRevisions(vhostName);
}

async function inspectRevision(rev: NginxRevisionSummaryDto): Promise<void> {
  if (!props.isAdmin || !props.host) return;
  detailController?.abort();
  const ctrl = new AbortController();
  detailController = ctrl;
  detailLoading.value = true;
  revisionsError.value = null;
  try {
    const res = await getHostNginxRevision(props.host.id, rev.id, ctrl.signal);
    if (detailController !== ctrl || ctrl.signal.aborted) return;
    inspectedRevision.value = res.data;
  } catch (err) {
    if (isAbortError(err) || detailController !== ctrl) return;
    revisionsError.value = err instanceof Error ? err.message : 'Failed to load revision detail.';
  } finally {
    if (detailController === ctrl) {
      detailController = null;
      detailLoading.value = false;
    }
  }
}

function openDeleteModal(vhost: NginxVhostSummaryDto): void {
  if (!props.isAdmin || submitting.value) return;
  rollbackTarget.value = null;
  deleteTarget.value = vhost;
  confirmApprovalId.value = '';
  confirmError.value = null;
  confirmTestFailed.value = null;
}

function openRollbackModal(rev: NginxRevisionSummaryDto): void {
  if (!props.isAdmin || !canRollbackRevision(rev) || submitting.value) return;
  deleteTarget.value = null;
  rollbackTarget.value = rev;
  confirmApprovalId.value = '';
  confirmError.value = null;
  confirmTestFailed.value = null;
}

function closeModals(): void {
  if (submitting.value) return;
  deleteTarget.value = null;
  rollbackTarget.value = null;
  confirmError.value = null;
  confirmTestFailed.value = null;
  cancelStepUpIfWaiting();
}

function handleVhostSaved(res: NginxVhostApplyResponse): void {
  editorOpen.value = false;
  editingVhost.value = null;
  actionNotice.value = `Applied ${res.applied.name} (rev #${res.revision_num}) — nginx -t OK & reloaded.`;
  void refresh();
}

function handleCertbotIssued(res: IssueNginxTlsCertResult): void {
  certbotOpen.value = false;
  actionNotice.value = `${res.renewed ? 'Renewed' : 'Issued'} TLS certificate for ${res.domain} (${res.cert_path}).`;
  void refresh();
}

async function runConfirmMutation(): Promise<void> {
  if (!props.host || !canConfirmMutation.value) return;
  const host = props.host;
  const del = deleteTarget.value;
  const rb = rollbackTarget.value;
  mutateController?.abort();
  const ctrl = new AbortController();
  mutateController = ctrl;
  submitting.value = true;
  confirmError.value = null;
  confirmTestFailed.value = null;

  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await app.requestStepUp({
        actionSummary: del
          ? `Delete Nginx vhost ${del.name} on ${host.hostname}`
          : `Rollback ${rb!.vhost_name} to rev #${rb!.revision_num} on ${host.hostname}`,
        resourceId: host.id,
        action: ACTION_HOST_NGINX_MUTATE,
        targetId: host.id,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken || ctrl.signal.aborted) return;

    const opts = { stepUpToken, approvalRequestId: confirmApprovalId.value.trim() || undefined, signal: ctrl.signal };
    if (del) {
      const res = await deleteHostNginxVhost(host.id, del.layout, del.name, del.sha256, opts);
      if (mutateController !== ctrl || ctrl.signal.aborted) return;
      actionNotice.value = `Deleted ${res.data.deleted.name} (tombstone rev #${res.data.revision_num}).`;
      deleteTarget.value = null;
    } else if (rb) {
      const res = await rollbackHostNginxRevision(host.id, rb.id, null, opts);
      if (mutateController !== ctrl || ctrl.signal.aborted) return;
      actionNotice.value = `Rolled back ${rb.vhost_name} to rev #${rb.revision_num} (new rev #${res.data.revision_num}).`;
      rollbackTarget.value = null;
    }
    confirmApprovalId.value = '';
    void refresh();
  } catch (err) {
    if (isAbortError(err) || mutateController !== ctrl) return;
    const ngxErr = extractNginxTestFailure(err);
    if (ngxErr) confirmTestFailed.value = ngxErr;
    else confirmError.value = err instanceof Error ? err.message : 'Nginx operation failed.';
  } finally {
    if (mutateController === ctrl) {
      mutateController = null;
      submitting.value = false;
    }
  }
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && (Boolean(deleteTarget.value) || Boolean(rollbackTarget.value)) && !submitting.value && !app.stepUpPrompt) {
    event.preventDefault();
    closeModals();
  }
}

watch(
  () => [props.host?.id ?? '', props.workspaceId] as const,
  () => {
    abortAll();
    editorOpen.value = false;
    editingVhost.value = null;
    certbotOpen.value = false;
    deleteTarget.value = null;
    rollbackTarget.value = null;
    historyFilterVhost.value = null;
    inspectedRevision.value = null;
    revisions.value = [];
    actionNotice.value = null;
    errorMessage.value = null;
    snapshot.value = null;
    void refresh();
  },
  { immediate: true },
);

watch(
  () => Boolean(deleteTarget.value) || Boolean(rollbackTarget.value),
  (open) => {
    if (open) window.addEventListener('keydown', onKeydown);
    else window.removeEventListener('keydown', onKeydown);
  },
);

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown);
  abortAll();
});

function refreshActivePanel(): void {
  if (panelMode.value === NGINX_PANEL_MODE.TRAFFIC && canReadNginxTraffic.value) {
    trafficRef.value?.refresh();
    return;
  }
  void refresh();
}

defineExpose({ refresh: refreshActivePanel });
</script>

<template>
  <div class="sysops-section" data-testid="host-nginx-panel">
    <div class="card section-head-card">
      <div class="head-badges">
        <span class="badge badge-sky font-mono"><BaseIcon name="globe" :size="12" /><span>{{ snapshot?.version || 'Nginx Proxy' }}</span></span>
        <span v-if="snapshot" class="badge font-mono" :class="snapshot.installed && snapshot.active ? 'badge-emerald' : 'badge-amber'">{{ !snapshot.installed ? 'Not Installed' : snapshot.active ? 'Active' : 'Inactive' }}</span>
        <span v-if="snapshot" class="badge badge-neutral font-mono">Layout: {{ snapshot.layout }}</span>
        <div v-if="canReadNginxTraffic" class="segmented-control" role="tablist" aria-label="Nginx view mode">
          <button
            type="button"
            role="tab"
            class="segmented-btn"
            :class="{ 'is-active': panelMode === NGINX_PANEL_MODE.CONFIG }"
            :aria-selected="panelMode === NGINX_PANEL_MODE.CONFIG"
            data-testid="nginx-mode-config"
            @click="panelMode = NGINX_PANEL_MODE.CONFIG"
          >
            Sites &amp; Config
          </button>
          <button
            type="button"
            role="tab"
            class="segmented-btn"
            :class="{ 'is-active': panelMode === NGINX_PANEL_MODE.TRAFFIC }"
            :aria-selected="panelMode === NGINX_PANEL_MODE.TRAFFIC"
            data-testid="nginx-mode-traffic"
            @click="panelMode = NGINX_PANEL_MODE.TRAFFIC"
          >
            Traffic &amp; Health
          </button>
        </div>
      </div>
      <div class="head-actions">
        <button v-if="isAdmin && panelMode === NGINX_PANEL_MODE.CONFIG" type="button" class="btn btn-secondary btn-sm" data-testid="nginx-certbot-btn" :disabled="!snapshot?.installed || submitting" @click="certbotOpen = true">
          <BaseIcon name="lucide:shield-check" :size="14" /><span>Issue TLS Cert</span>
        </button>
        <button v-if="isAdmin && panelMode === NGINX_PANEL_MODE.CONFIG" type="button" class="btn btn-primary btn-sm" data-testid="nginx-new-vhost-btn" :disabled="!snapshot?.installed || submitting" @click="openCreateVhost">
          <BaseIcon name="plus" :size="14" /><span>New Vhost</span>
        </button>
        <button v-if="panelMode === NGINX_PANEL_MODE.CONFIG" type="button" class="btn btn-secondary btn-sm" :disabled="!host || loading" @click="refresh">
          <span v-if="loading" class="spinner" aria-hidden="true" /><BaseIcon v-else name="refresh" :size="13" /><span>Refresh</span>
        </button>
      </div>
    </div>

    <HostNginxTrafficPanel
      v-if="panelMode === NGINX_PANEL_MODE.TRAFFIC && canReadNginxTraffic"
      ref="trafficRef"
      :host="host"
      :workspace-id="workspaceId"
    />

    <template v-else>
    <div v-if="actionNotice" class="notice-banner" role="status">
      <span>{{ actionNotice }}</span><button type="button" class="btn btn-ghost btn-xs" @click="actionNotice = null">Dismiss</button>
    </div>
    <div v-if="errorMessage" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="15" /><span class="flex-1">{{ errorMessage }}</span>
      <button type="button" class="btn btn-secondary btn-xs" @click="refresh">Retry</button>
    </div>
    <div v-if="loading && !snapshot" class="card skeleton-box" aria-busy="true">
      <USkeleton class="h-10 w-full" /><USkeleton class="h-10 w-full" />
    </div>

    <EmptyState v-else-if="snapshot && !snapshot.installed" compact icon="globe" title="Nginx is not installed on this host" description="Install nginx on the node to manage virtual hosts, SSL expiry radar, and atomic rollback revisions." />

    <template v-else-if="snapshot">
      <EmptyState v-if="snapshot.vhosts.length === 0" compact icon="globe" title="No virtual hosts found" description="Create a virtual host config validated via nginx -t with automatic rollback." />
      <div v-else class="table-scroll-wrapper">
        <table class="operational-table" data-testid="nginx-vhosts-table">
          <thead>
            <tr>
              <th scope="col">Name</th><th scope="col">Layout</th><th scope="col">Enabled</th><th scope="col">Domains</th><th scope="col">Ports</th><th scope="col">Upstreams</th><th scope="col">SSL Cert Expiry</th><th scope="col" class="text-right">Actions</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="v in snapshot.vhosts" :key="`${v.layout}:${v.name}`">
              <td class="font-mono font-semibold">{{ v.name }}</td>
              <td class="font-mono">{{ v.layout }}</td>
              <td><span class="badge font-mono" :class="v.enabled ? 'badge-emerald' : 'badge-neutral'">{{ v.enabled ? 'Enabled' : 'Disabled' }}</span></td>
              <td class="font-mono wrap-td">{{ v.server_names.join(', ') || '--' }}</td>
              <td class="font-mono wrap-td">{{ v.listens.join(', ') || '--' }}</td>
              <td class="font-mono wrap-td">{{ v.proxy_passes.join(', ') || '--' }}</td>
              <td>
                <span v-if="worstCert(v.ssl_certs)" class="badge font-mono" :class="certBadgeClass(worstCert(v.ssl_certs)!)" :data-testid="`nginx-cert-pill-${v.name}`" :title="worstCert(v.ssl_certs)!.cert_path">{{ certLabel(worstCert(v.ssl_certs)!) }}</span>
                <span v-else class="sub-copy font-mono">HTTP only</span>
              </td>
              <td class="text-right">
                <div class="row-actions">
                  <button v-if="isAdmin" type="button" class="btn btn-secondary btn-xs" :data-testid="`nginx-edit-${v.name}`" :disabled="submitting" @click="openEditVhost(v)">Edit</button>
                  <button type="button" class="btn btn-ghost btn-xs" :data-testid="`nginx-history-${v.name}`" @click="openHistoryForVhost(v.name)">History</button>
                  <button v-if="isAdmin" type="button" class="btn btn-danger btn-xs" :data-testid="`nginx-delete-${v.name}`" :disabled="submitting" @click="openDeleteModal(v)">Delete</button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <section class="sub-block" data-testid="nginx-revisions-section">
        <div class="rev-head">
          <h3 class="section-cap font-mono">REVISION HISTORY &amp; 1-CLICK ROLLBACK<template v-if="historyFilterVhost"> · {{ historyFilterVhost }}</template></h3>
          <button v-if="historyFilterVhost" type="button" class="btn btn-ghost btn-xs" @click="openHistoryForVhost(null)">Show All Vhosts</button>
        </div>
        <div v-if="revisionsError" class="alert-banner" role="alert"><BaseIcon name="alert-circle" :size="15" /><span>{{ revisionsError }}</span></div>
        <div v-if="inspectedRevision" class="card rev-preview" data-testid="nginx-rev-detail-preview">
          <div class="rev-head">
            <span class="font-mono sub-copy">Inspecting {{ inspectedRevision.vhost_name }} · rev #{{ inspectedRevision.revision_num }} · sha:{{ truncateDigest(inspectedRevision.content_sha256, 12) }}</span>
            <button type="button" class="btn btn-ghost btn-xs" @click="inspectedRevision = null">Close Preview</button>
          </div>
          <pre class="rev-code font-mono">{{ inspectedRevision.content_utf8 || '(empty delete tombstone)' }}</pre>
        </div>
        <div v-if="revisionsLoading && revisions.length === 0" class="card skeleton-box" aria-busy="true"><USkeleton class="h-8 w-full" /></div>
        <EmptyState v-else-if="revisions.length === 0" compact icon="lucide:history" title="No persisted Nginx revisions yet" description="Every applied, deleted, or rolled-back vhost records an immutable revision in PostgreSQL." />
        <div v-else class="table-scroll-wrapper">
          <table class="operational-table" data-testid="nginx-revisions-table">
            <thead>
              <tr><th scope="col">Rev</th><th scope="col">Vhost</th><th scope="col">Kind</th><th scope="col">SHA-256</th><th scope="col">Timestamp</th><th v-if="isAdmin" scope="col" class="text-right">Actions</th></tr>
            </thead>
            <tbody>
              <tr v-for="rev in revisions" :key="rev.id">
                <td class="font-mono tabular-nums font-semibold">#{{ rev.revision_num }}</td>
                <td class="font-mono">{{ rev.vhost_name }} <span class="sub-copy">({{ rev.layout }})</span></td>
                <td><span class="badge font-mono" :class="rev.change_kind === NGINX_STORED_REVISION_KIND.DELETE ? 'badge-rose' : rev.change_kind === NGINX_STORED_REVISION_KIND.ROLLBACK ? 'badge-amber' : 'badge-sky'">{{ rev.change_kind }}</span></td>
                <td class="font-mono">{{ truncateDigest(rev.content_sha256, 12) }}</td>
                <td class="font-mono">{{ formatUtcTimestamp(rev.created_at) }}</td>
                <td v-if="isAdmin" class="text-right">
                  <div class="row-actions">
                    <button type="button" class="btn btn-ghost btn-xs" :data-testid="`nginx-rev-inspect-${rev.id}`" :disabled="detailLoading" @click="inspectRevision(rev)">Inspect</button>
                    <button v-if="canRollbackRevision(rev)" type="button" class="btn btn-secondary btn-xs" :data-testid="`nginx-rev-rollback-${rev.id}`" :disabled="submitting" @click="openRollbackModal(rev)">
                      <BaseIcon name="lucide:rotate-ccw" :size="12" /><span>Rollback</span>
                    </button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>
    </template>
    </template>

    <HostNginxVhostModal v-if="host" :open="editorOpen" :node-id="host.id" :hostname="host.hostname" :default-layout="snapshot?.layout ?? NGINX_LAYOUT.CONF_D" :editing-vhost="editingVhost" @close="editorOpen = false; editingVhost = null" @saved="handleVhostSaved" />
    <HostCertbotModal v-if="host" :open="certbotOpen" :node-id="host.id" :hostname="host.hostname" @close="certbotOpen = false" @issued="handleCertbotIssued" />

    <Teleport to="body">
      <div v-if="(deleteTarget || rollbackTarget) && host" class="modal-backdrop z-100" :data-testid="deleteTarget ? 'nginx-delete-dialog' : 'nginx-rollback-dialog'" @click.self="closeModals">
        <section class="modal-dialog ngx-confirm" role="dialog" aria-modal="true" :aria-label="deleteTarget ? 'Delete Nginx Vhost' : 'Rollback Nginx Revision'">
          <header class="modal-head">
            <h2 class="modal-title font-mono">
              {{ deleteTarget ? `Delete Vhost ${deleteTarget.name}` : `Rollback ${rollbackTarget!.vhost_name} -> rev #${rollbackTarget!.revision_num}` }}
            </h2>
            <button type="button" class="btn btn-ghost icon-btn" aria-label="Close modal" :disabled="submitting" @click="closeModals"><BaseIcon name="x" :size="16" /></button>
          </header>
          <p class="sub-copy font-mono">
            {{ deleteTarget ? `A pre-delete snapshot is saved before removing ${deleteTarget.path} and validating nginx -t.` : `Restores sha:${truncateDigest(rollbackTarget!.content_sha256, 12)} with nginx -t pre-flight validation and automatic rollback on failure.` }}
          </p>
          <div v-if="confirmTestFailed" class="alert-banner" role="alert"><BaseIcon name="alert-circle" :size="15" /><span>{{ confirmTestFailed.nginx_test_stderr }}</span></div>
          <div v-if="confirmError" class="alert-banner" role="alert"><BaseIcon name="alert-circle" :size="15" /><span>{{ confirmError }}</span></div>
          <FourEyesApprovalBar
            v-model="confirmApprovalId"
            :action-kind="ACTION_HOST_NGINX_MUTATE"
            :target-id="host.id"
            :target-label="`${host.hostname}:${deleteTarget ? deleteTarget.name : rollbackTarget!.vhost_name}`"
            :payload="confirmPayload"
            :mandatory="true"
            :reason="deleteTarget ? `Delete Nginx vhost ${deleteTarget.name} on ${host.hostname}` : `Rollback ${rollbackTarget!.vhost_name} to rev #${rollbackTarget!.revision_num}`"
            :input-test-id="deleteTarget ? 'nginx-delete-approval-input' : 'nginx-rollback-approval-input'"
            :queue-btn-test-id="deleteTarget ? 'nginx-delete-queue-approval-btn' : 'nginx-rollback-queue-approval-btn'"
            :disabled="submitting"
          />
          <footer class="modal-actions">
            <button type="button" class="btn btn-secondary" :disabled="submitting" @click="closeModals">Cancel</button>
            <button type="button" class="btn" :class="deleteTarget ? 'btn-danger' : 'btn-primary'" :data-testid="deleteTarget ? 'nginx-delete-confirm-btn' : 'nginx-rollback-confirm-btn'" :disabled="!canConfirmMutation" @click="runConfirmMutation">
              <span v-if="submitting" class="spinner" aria-hidden="true" />
              <span>{{ submitting ? (deleteTarget ? 'Deleting...' : 'Rolling Back...') : (deleteTarget ? 'Delete Vhost' : 'Confirm Rollback') }}</span>
            </button>
          </footer>
        </section>
      </div>
    </Teleport>
  </div>
</template>

<style scoped>
.sysops-section { display: flex; flex-direction: column; gap: 12px; }
.section-head-card, .rev-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.section-head-card { padding: 12px 16px; }
.head-badges, .head-actions, .row-actions, .modal-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.row-actions, .modal-actions { justify-content: flex-end; }
.wrap-td { max-width: 220px; overflow-wrap: anywhere; font-size: 11px; }
.sub-block { display: flex; flex-direction: column; gap: 8px; }
.section-cap { font-size: 11px; font-weight: 600; letter-spacing: 0.05em; color: var(--text-muted); margin: 0; }
.rev-preview { padding: 10px 12px; display: flex; flex-direction: column; gap: 8px; }
.rev-code { margin: 0; padding: 10px 12px; border-radius: var(--rounded-md); background-color: var(--bg-terminal); border: 1px solid var(--color-border-subtle); font-size: 11px; max-height: 220px; overflow: auto; white-space: pre; }
.notice-banner { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.skeleton-box { display: flex; flex-direction: column; gap: 8px; padding: 16px; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.ngx-confirm { width: min(600px, 95vw); max-height: 90vh; overflow-y: auto; display: flex; flex-direction: column; gap: 12px; }
.modal-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; word-break: break-all; }
</style>
