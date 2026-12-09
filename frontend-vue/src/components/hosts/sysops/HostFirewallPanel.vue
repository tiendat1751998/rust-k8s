<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import { APPROVAL_UUID_REGEX } from '@/api/approvals';
import { ApiError } from '@/api/client';
import type { HostSummaryDto } from '@/api/hosts';
import {
  ACTION_HOST_FIREWALL_MUTATE,
  FIREWALL_ACTION,
  FIREWALL_BACKEND,
  FIREWALL_DIRECTION,
  FIREWALL_PROTOCOL,
  PROTECTED_FIREWALL_TCP_PORTS,
  addHostFirewallRule,
  buildFirewallAddApprovalPayload,
  buildFirewallDeleteApprovalPayload,
  deleteHostFirewallRule,
  findOverlappingProtectedPort,
  inspectHostFirewall,
  validateFirewallCommentClient,
  validateFirewallPortSpecClient,
  validateFirewallSourceCidrClient,
  type FirewallDirection,
  type FirewallProtocol,
  type FirewallRuleAction,
  type FirewallRuleDto,
  type HostFirewallSnapshot,
} from '@/api/sysops';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import { formatUtcTimestamp, isAbortError, truncateDigest } from '@/utils/format';

const props = defineProps<{
  host: HostSummaryDto | null;
  isAdmin: boolean;
  workspaceId: string;
}>();

const app = useAppStore();
const auth = useAuthStore();
const uid = useId();
const portId = `fw-port-${uid}`;
const protoId = `fw-proto-${uid}`;
const actionId = `fw-action-${uid}`;
const dirId = `fw-dir-${uid}`;
const cidrId = `fw-cidr-${uid}`;
const commentId = `fw-comment-${uid}`;

const loading = ref(false);
const submitting = ref(false);
const errorMessage = ref<string | null>(null);
const actionNotice = ref<string | null>(null);
const snapshot = ref<HostFirewallSnapshot | null>(null);

const addModalOpen = ref(false);
const draftPort = ref('');
const draftProtocol = ref<FirewallProtocol>(FIREWALL_PROTOCOL.TCP);
const draftAction = ref<FirewallRuleAction>(FIREWALL_ACTION.ALLOW);
const draftDirection = ref<FirewallDirection>(FIREWALL_DIRECTION.IN);
const draftCidr = ref('');
const draftComment = ref('');
const addApprovalId = ref('');
const addError = ref<string | null>(null);

const deleteTarget = ref<FirewallRuleDto | null>(null);
const deleteApprovalId = ref('');
const deleteError = ref<string | null>(null);
const deleteConflict = ref(false);

let inspectController: AbortController | null = null;
let mutateController: AbortController | null = null;
let awaitingStepUp = false;

const protectedPorts = computed<readonly number[]>(() =>
  snapshot.value?.protected_tcp_ports?.length ? snapshot.value.protected_tcp_ports : PROTECTED_FIREWALL_TCP_PORTS,
);
const canMutateRules = computed(() => Boolean(props.isAdmin && props.host && snapshot.value?.writable));
const portError = computed(() =>
  draftPort.value.trim()
    ? validateFirewallPortSpecClient(draftPort.value, draftProtocol.value)
    : 'Port or range is required.',
);
const cidrError = computed(() => validateFirewallSourceCidrClient(draftCidr.value));
const commentError = computed(() => validateFirewallCommentClient(draftComment.value));

const antiLockoutError = computed(() => {
  if (draftAction.value !== FIREWALL_ACTION.DENY && draftAction.value !== FIREWALL_ACTION.REJECT) return null;
  const hit = findOverlappingProtectedPort(draftPort.value, draftProtocol.value, protectedPorts.value);
  return hit !== null ? `Anti-lockout guard blocks ${draftAction.value.toUpperCase()} on protected TCP port ${hit}.` : null;
});

const addApprovalPayload = computed<Record<string, unknown> | null>(() => {
  if (!props.host || portError.value || cidrError.value || commentError.value || antiLockoutError.value) return null;
  return buildFirewallAddApprovalPayload(props.host.id, {
    action: draftAction.value,
    direction: draftDirection.value,
    protocol: draftProtocol.value,
    port_spec: draftPort.value.trim(),
    from_cidr: draftCidr.value.trim() || null,
    comment: draftComment.value.trim() || null,
  });
});

const canSubmitAdd = computed(() =>
  Boolean(props.host && !submitting.value && addApprovalPayload.value) &&
  (auth.canBypassFourEyes || APPROVAL_UUID_REGEX.test(addApprovalId.value.trim())),
);

const deleteApprovalPayload = computed<Record<string, unknown> | null>(() =>
  props.host && deleteTarget.value?.number
    ? buildFirewallDeleteApprovalPayload(props.host.id, deleteTarget.value.number, deleteTarget.value.rule_fingerprint)
    : null,
);

const canSubmitDelete = computed(() =>
  Boolean(props.host && deleteTarget.value?.number && !submitting.value) &&
  (auth.canBypassFourEyes || APPROVAL_UUID_REGEX.test(deleteApprovalId.value.trim())),
);

function backendLabel(backend: string): string {
  if (backend === FIREWALL_BACKEND.UFW) return 'UFW';
  if (backend === FIREWALL_BACKEND.NFTABLES) return 'nftables (read-only)';
  if (backend === FIREWALL_BACKEND.IPTABLES) return 'iptables (read-only)';
  return 'None Detected';
}

function actionBadgeClass(act: FirewallRuleAction): string {
  if (act === FIREWALL_ACTION.ALLOW) return 'badge-emerald';
  if (act === FIREWALL_ACTION.LIMIT) return 'badge-amber';
  return 'badge-rose';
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
  mutateController?.abort();
  mutateController = null;
  loading.value = false;
  submitting.value = false;
  cancelStepUpIfWaiting();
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
    errorMessage.value = 'Agent tunnel is disconnected — firewall inspection requires an active tunnel.';
    return;
  }
  const hostId = props.host.id;
  const ctrl = new AbortController();
  inspectController = ctrl;
  loading.value = true;
  errorMessage.value = null;
  try {
    const res = await inspectHostFirewall(hostId, ctrl.signal);
    if (inspectController !== ctrl || ctrl.signal.aborted || props.host?.id !== hostId) return;
    snapshot.value = res.data;
  } catch (err) {
    if (isAbortError(err) || inspectController !== ctrl) return;
    snapshot.value = null;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to inspect host firewall.';
  } finally {
    if (inspectController === ctrl) {
      inspectController = null;
      loading.value = false;
    }
  }
}

function openAddModal(): void {
  if (!canMutateRules.value || submitting.value) return;
  draftPort.value = '';
  draftProtocol.value = FIREWALL_PROTOCOL.TCP;
  draftAction.value = FIREWALL_ACTION.ALLOW;
  draftDirection.value = FIREWALL_DIRECTION.IN;
  draftCidr.value = '';
  draftComment.value = '';
  addApprovalId.value = '';
  addError.value = null;
  addModalOpen.value = true;
}

function openDeleteModal(rule: FirewallRuleDto): void {
  if (!canMutateRules.value || rule.protected || !rule.number || submitting.value) return;
  deleteTarget.value = rule;
  deleteApprovalId.value = '';
  deleteError.value = null;
  deleteConflict.value = false;
}

function closeModals(): void {
  if (submitting.value) return;
  addModalOpen.value = false;
  deleteTarget.value = null;
  addError.value = null;
  deleteError.value = null;
  deleteConflict.value = false;
  cancelStepUpIfWaiting();
}

async function runMutation(
  summary: string,
  exec: (stepUpToken: string, signal: AbortSignal) => Promise<void>,
  onError: (err: unknown) => void,
): Promise<void> {
  if (!props.host) return;
  const hostId = props.host.id;
  mutateController?.abort();
  const ctrl = new AbortController();
  mutateController = ctrl;
  submitting.value = true;
  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await app.requestStepUp({
        actionSummary: summary,
        resourceId: hostId,
        action: ACTION_HOST_FIREWALL_MUTATE,
        targetId: hostId,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken || ctrl.signal.aborted) return;
    await exec(stepUpToken, ctrl.signal);
  } catch (err) {
    if (!isAbortError(err) && mutateController === ctrl) onError(err);
  } finally {
    if (mutateController === ctrl) {
      mutateController = null;
      submitting.value = false;
    }
  }
}

async function submitAddRule(): Promise<void> {
  if (!props.host || !canSubmitAdd.value) return;
  const host = props.host;
  addError.value = null;
  await runMutation(
    `Add ${draftAction.value.toUpperCase()} ${draftPort.value.trim()}/${draftProtocol.value} rule on ${host.hostname}`,
    async (stepUpToken, signal) => {
      const res = await addHostFirewallRule(
        host.id,
        {
          action: draftAction.value,
          direction: draftDirection.value,
          protocol: draftProtocol.value,
          port_spec: draftPort.value.trim(),
          from_cidr: draftCidr.value.trim() || null,
          comment: draftComment.value.trim() || null,
        },
        { stepUpToken, approvalRequestId: addApprovalId.value.trim() || undefined, signal },
      );
      if (signal.aborted) return;
      snapshot.value = res.data.snapshot;
      actionNotice.value = res.data.summary || 'Firewall rule added.';
      addModalOpen.value = false;
      addApprovalId.value = '';
    },
    (err) => {
      addError.value = err instanceof Error ? err.message : 'Failed to add firewall rule.';
    },
  );
}

async function submitDeleteRule(): Promise<void> {
  if (!props.host || !deleteTarget.value?.number || !canSubmitDelete.value) return;
  const host = props.host;
  const target = deleteTarget.value;
  deleteError.value = null;
  deleteConflict.value = false;
  await runMutation(
    `Delete firewall rule #${target.number} on ${host.hostname}`,
    async (stepUpToken, signal) => {
      const res = await deleteHostFirewallRule(host.id, target.number!, target.rule_fingerprint, {
        stepUpToken,
        approvalRequestId: deleteApprovalId.value.trim() || undefined,
        signal,
      });
      if (signal.aborted) return;
      snapshot.value = res.data.snapshot;
      actionNotice.value = res.data.summary || `Deleted firewall rule #${target.number}.`;
      deleteTarget.value = null;
      deleteApprovalId.value = '';
    },
    (err) => {
      deleteConflict.value = err instanceof ApiError && (err.status === 409 || err.code === 'CONFLICT');
      deleteError.value = err instanceof Error ? err.message : 'Failed to delete firewall rule.';
    },
  );
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && (addModalOpen.value || Boolean(deleteTarget.value)) && !submitting.value && !app.stepUpPrompt) {
    event.preventDefault();
    closeModals();
  }
}

watch(
  () => [props.host?.id ?? '', props.workspaceId] as const,
  () => {
    abortAll();
    addModalOpen.value = false;
    deleteTarget.value = null;
    actionNotice.value = null;
    errorMessage.value = null;
    snapshot.value = null;
    void refresh();
  },
  { immediate: true },
);

watch(
  () => addModalOpen.value || Boolean(deleteTarget.value),
  (open) => {
    if (open) window.addEventListener('keydown', onKeydown);
    else window.removeEventListener('keydown', onKeydown);
  },
);

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown);
  abortAll();
});

defineExpose({ refresh });
</script>

<template>
  <div class="sysops-section" data-testid="host-firewall-panel">
    <div class="card section-head-card">
      <div class="head-left">
        <div class="head-badges">
          <span class="badge badge-sky font-mono"><BaseIcon name="shield" :size="12" /><span>{{ snapshot ? backendLabel(snapshot.backend) : 'Firewall' }}</span></span>
          <span v-if="snapshot" class="badge font-mono" :class="snapshot.active ? 'badge-emerald' : 'badge-amber'">{{ snapshot.active ? 'Active' : 'Inactive' }}</span>
          <span v-if="snapshot?.default_incoming" class="badge badge-neutral font-mono">IN: {{ snapshot.default_incoming }}</span>
          <span v-if="snapshot?.default_outgoing" class="badge badge-neutral font-mono">OUT: {{ snapshot.default_outgoing }}</span>
        </div>
        <div class="protected-strip font-mono" data-testid="fw-protected-ports-strip">
          <BaseIcon name="lucide:shield-check" :size="13" /><span>Protected Anti-Lockout TCP Ports:</span>
          <span v-for="p in protectedPorts" :key="p" class="badge badge-teal font-mono">{{ p }}</span>
        </div>
      </div>
      <div class="head-actions">
        <button v-if="isAdmin" type="button" class="btn btn-primary btn-sm" data-testid="fw-add-rule-btn" :disabled="!canMutateRules || submitting" :title="snapshot && !snapshot.writable ? 'Write mutations require active UFW backend' : undefined" @click="openAddModal">
          <BaseIcon name="plus" :size="14" /><span>Add Rule</span>
        </button>
        <button type="button" class="btn btn-secondary btn-sm" data-testid="fw-refresh-btn" :disabled="!host || loading" @click="refresh">
          <span v-if="loading" class="spinner" aria-hidden="true" /><BaseIcon v-else name="refresh" :size="14" /><span>Refresh</span>
        </button>
      </div>
    </div>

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

    <EmptyState
      v-else-if="snapshot && snapshot.rules.length === 0"
      compact
      icon="shield"
      title="No firewall rules parsed"
      :description="snapshot.backend === FIREWALL_BACKEND.NONE ? 'No UFW, nftables, or iptables ruleset detected on this host.' : 'The detected firewall backend currently reports zero active rules.'"
    />

    <div v-else-if="snapshot" class="table-scroll-wrapper">
      <table class="operational-table" data-testid="fw-rules-table">
        <thead>
          <tr>
            <th scope="col">#</th>
            <th scope="col">Action</th>
            <th scope="col">Dir</th>
            <th scope="col">Port / Proto</th>
            <th scope="col">Source</th>
            <th scope="col">Comment / Guard</th>
            <th v-if="isAdmin" scope="col" class="text-right">Actions</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="(rule, idx) in snapshot.rules" :key="`${rule.rule_fingerprint}-${idx}`">
            <td class="font-mono tabular-nums">{{ rule.number ?? '--' }}</td>
            <td><span class="badge font-mono" :class="actionBadgeClass(rule.action)">{{ rule.action.toUpperCase() }}</span></td>
            <td class="font-mono">{{ rule.direction.toUpperCase() }}</td>
            <td class="font-mono font-semibold">{{ rule.port_spec }}/{{ rule.protocol }} <span v-if="rule.v6" class="badge badge-neutral">v6</span></td>
            <td class="font-mono">{{ rule.from }}</td>
            <td>
              <div class="rule-meta-cell">
                <span v-if="rule.protected" class="badge badge-teal font-mono" :data-testid="`fw-protected-pill-${rule.number ?? idx}`">
                  <BaseIcon name="lucide:shield-check" :size="12" /><span>Protected</span>
                </span>
                <span class="sub-copy">{{ rule.comment || rule.raw }}</span>
              </div>
            </td>
            <td v-if="isAdmin" class="text-right">
              <div class="row-actions">
                <button type="button" class="btn btn-danger btn-xs" :data-testid="`fw-delete-rule-${rule.number ?? idx}`" :disabled="!canMutateRules || rule.protected || !rule.number || submitting" :title="rule.protected ? 'Protected anti-lockout rule cannot be deleted' : 'Delete rule with fingerprint CAS'" @click="openDeleteModal(rule)">
                  Delete
                </button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <div v-if="snapshot" class="meta-foot font-mono">
      <span>Checked {{ formatUtcTimestamp(snapshot.checked_at) }}</span><span v-if="snapshot.truncated"> · Ruleset truncated at cap</span>
    </div>

    <Teleport to="body">
      <div v-if="addModalOpen && host" class="modal-backdrop z-100" data-testid="fw-add-dialog" @click.self="closeModals">
        <section class="modal-dialog fw-modal" role="dialog" aria-modal="true" aria-label="Add Firewall Rule">
          <header class="modal-head">
            <h2 class="modal-title">Add Firewall Rule · {{ host.hostname }}</h2>
            <button type="button" class="btn btn-ghost icon-btn" aria-label="Close modal" :disabled="submitting" @click="closeModals"><BaseIcon name="x" :size="16" /></button>
          </header>
          <div v-if="addError" class="alert-banner" role="alert" data-testid="fw-add-error"><BaseIcon name="alert-circle" :size="15" /><span>{{ addError }}</span></div>
          <div class="form-grid">
            <div class="field-group">
              <label :for="portId" class="field-label">Port or Range (1-65535)</label>
              <input :id="portId" v-model="draftPort" type="text" class="input font-mono" data-testid="fw-port-input" placeholder="e.g. 8080 or 8000:8100" :disabled="submitting" />
              <span v-if="draftPort && portError" class="field-err">{{ portError }}</span>
            </div>
            <div class="field-group">
              <label :for="protoId" class="field-label">Protocol</label>
              <select :id="protoId" v-model="draftProtocol" class="select font-mono" data-testid="fw-proto-select" :disabled="submitting">
                <option :value="FIREWALL_PROTOCOL.TCP">TCP</option>
                <option :value="FIREWALL_PROTOCOL.UDP">UDP</option>
                <option :value="FIREWALL_PROTOCOL.ANY">Any</option>
              </select>
            </div>
            <div class="field-group">
              <label :for="actionId" class="field-label">Action</label>
              <select :id="actionId" v-model="draftAction" class="select font-mono" data-testid="fw-action-select" :disabled="submitting">
                <option :value="FIREWALL_ACTION.ALLOW">Allow</option>
                <option :value="FIREWALL_ACTION.DENY">Deny</option>
                <option :value="FIREWALL_ACTION.REJECT">Reject</option>
                <option :value="FIREWALL_ACTION.LIMIT">Limit (Rate)</option>
              </select>
            </div>
            <div class="field-group">
              <label :for="dirId" class="field-label">Direction</label>
              <select :id="dirId" v-model="draftDirection" class="select font-mono" data-testid="fw-dir-select" :disabled="submitting">
                <option :value="FIREWALL_DIRECTION.IN">Inbound (IN)</option>
                <option :value="FIREWALL_DIRECTION.OUT">Outbound (OUT)</option>
              </select>
            </div>
            <div class="field-group">
              <label :for="cidrId" class="field-label">Source IP / CIDR (Optional)</label>
              <input :id="cidrId" v-model="draftCidr" type="text" class="input font-mono" data-testid="fw-cidr-input" placeholder="any or 203.0.113.0/24" :disabled="submitting" />
              <span v-if="cidrError" class="field-err">{{ cidrError }}</span>
            </div>
            <div class="field-group">
              <label :for="commentId" class="field-label">Comment (Optional)</label>
              <input :id="commentId" v-model="draftComment" type="text" class="input" data-testid="fw-comment-input" placeholder="Service description" :disabled="submitting" />
              <span v-if="commentError" class="field-err">{{ commentError }}</span>
            </div>
          </div>
          <div v-if="antiLockoutError" class="alert-banner" role="alert" data-testid="fw-antilockout-alert">
            <BaseIcon name="lucide:shield-alert" :size="15" /><span>{{ antiLockoutError }}</span>
          </div>
          <FourEyesApprovalBar v-model="addApprovalId" :action-kind="ACTION_HOST_FIREWALL_MUTATE" :target-id="host.id" :target-label="host.hostname" :payload="addApprovalPayload" :mandatory="true" :reason="`Add firewall rule on ${host.hostname}`" input-test-id="fw-add-approval-input" queue-btn-test-id="fw-add-queue-approval-btn" :disabled="submitting" />
          <footer class="modal-actions">
            <button type="button" class="btn btn-secondary" :disabled="submitting" @click="closeModals">Cancel</button>
            <button type="button" class="btn btn-primary" data-testid="fw-add-submit-btn" :disabled="!canSubmitAdd" @click="submitAddRule">
              <span v-if="submitting" class="spinner" aria-hidden="true" /><span>{{ submitting ? 'Applying...' : 'Add Firewall Rule' }}</span>
            </button>
          </footer>
        </section>
      </div>

      <div v-if="deleteTarget && host" class="modal-backdrop z-100" data-testid="fw-delete-dialog" @click.self="closeModals">
        <section class="modal-dialog fw-modal" role="dialog" aria-modal="true" aria-label="Delete Firewall Rule">
          <header class="modal-head">
            <h2 class="modal-title">Delete Rule #{{ deleteTarget.number }} · {{ host.hostname }}</h2>
            <button type="button" class="btn btn-ghost icon-btn" aria-label="Close modal" :disabled="submitting" @click="closeModals"><BaseIcon name="x" :size="16" /></button>
          </header>
          <p class="sub-copy font-mono">{{ deleteTarget.raw }} · sha:{{ truncateDigest(deleteTarget.rule_fingerprint, 12) }}</p>
          <div v-if="deleteError" class="alert-banner" role="alert" data-testid="fw-delete-error">
            <BaseIcon name="alert-circle" :size="15" /><span class="flex-1">{{ deleteError }}</span>
            <button v-if="deleteConflict" type="button" class="btn btn-secondary btn-xs" data-testid="fw-delete-refresh-btn" :disabled="submitting" @click="closeModals(); refresh()">Refresh Rules</button>
          </div>
          <FourEyesApprovalBar v-model="deleteApprovalId" :action-kind="ACTION_HOST_FIREWALL_MUTATE" :target-id="host.id" :target-label="`${host.hostname} rule #${deleteTarget.number}`" :payload="deleteApprovalPayload" :mandatory="true" :reason="`Delete firewall rule #${deleteTarget.number} on ${host.hostname}`" input-test-id="fw-delete-approval-input" queue-btn-test-id="fw-delete-queue-approval-btn" :disabled="submitting" />
          <footer class="modal-actions">
            <button type="button" class="btn btn-secondary" :disabled="submitting" @click="closeModals">Cancel</button>
            <button type="button" class="btn btn-danger" data-testid="fw-delete-confirm-btn" :disabled="!canSubmitDelete" @click="submitDeleteRule">
              <span v-if="submitting" class="spinner" aria-hidden="true" /><span>{{ submitting ? 'Deleting...' : 'Delete Rule' }}</span>
            </button>
          </footer>
        </section>
      </div>
    </Teleport>
  </div>
</template>

<style scoped>
.sysops-section { display: flex; flex-direction: column; gap: 12px; }
.section-head-card { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; flex-wrap: wrap; padding: 12px 16px; }
.head-left { display: flex; flex-direction: column; gap: 8px; min-width: 0; }
.head-badges, .protected-strip, .head-actions, .rule-meta-cell, .row-actions, .modal-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.protected-strip { font-size: 11px; color: var(--text-muted); }
.row-actions, .modal-actions { justify-content: flex-end; }
.notice-banner { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.skeleton-box { display: flex; flex-direction: column; gap: 8px; padding: 16px; }
.meta-foot, .sub-copy { font-size: 11px; color: var(--text-muted); }
.fw-modal { width: min(620px, 95vw); max-height: 90vh; overflow-y: auto; display: flex; flex-direction: column; gap: 12px; }
.modal-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.form-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
.field-err { font-size: 11px; color: var(--color-status-offline); }
@media (max-width: 639.98px) { .form-grid { grid-template-columns: minmax(0, 1fr); } }
</style>
