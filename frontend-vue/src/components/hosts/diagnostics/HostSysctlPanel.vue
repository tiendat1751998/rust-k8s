<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import {
  ACTION_HOST_SYSCTL_WRITE,
  NODE_LEASE_CAPABILITY,
  buildHostSysctlApplyApprovalPayload,
  validateOptionalApprovalUuid,
} from '@/api/approvals';
import { ApiError } from '@/api/client';
import {
  SYSCTL_PREFIX_OPTIONS,
  applyHostSysctl,
  inspectHostSysctl,
  isHostSysctlWriteEnabled,
  type InspectSysctlResponse,
  type SysctlEntry,
} from '@/api/hostDiagnostics';
import type { HostSummaryDto } from '@/api/hosts';
import { CAPABILITY, RESOURCE_KIND } from '@/api/iam';
import AgentLeaseQuickBar from '@/components/common/AgentLeaseQuickBar.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import { formatUtcTimestamp, isAbortError } from '@/utils/format';

const props = defineProps<{
  host: HostSummaryDto;
  isAdmin: boolean;
  workspaceId?: string;
}>();

const auth = useAuthStore();
const app = useAppStore();

const selectedPrefix = ref('');
const searchText = ref('');
const loading = ref(false);
const errorMessage = ref<string | null>(null);
const response = ref<InspectSysctlResponse | null>(null);

const editingKey = ref<string | null>(null);
const editValue = ref('');
const editPersist = ref(true);
const approvalId = ref('');
const applying = ref(false);
const applyError = ref<string | null>(null);
const applySuccess = ref<string | null>(null);

let activeController: AbortController | null = null;
let applyController: AbortController | null = null;
let fetchEpoch = 0;
let applyEpoch = 0;
let stepUpPending = false;

const canReadSysctl = computed(() =>
  auth.can(CAPABILITY.SYSOPS_READ, {
    resourceKind: RESOURCE_KIND.NODE,
    resourceId: props.host.id,
    clusterId: props.host.cluster_id ?? null,
  }),
);

const canWriteSysctl = computed(
  () =>
    (auth.isCustomPolicyOnly || (props.isAdmin && auth.isAdmin)) &&
    auth.can(CAPABILITY.SYSOPS_WRITE, {
      resourceKind: RESOURCE_KIND.NODE,
      resourceId: props.host.id,
      clusterId: props.host.cluster_id ?? null,
    }),
);

const entries = computed(() => response.value?.entries ?? []);

const agentAllowsWrite = computed(() => isHostSysctlWriteEnabled(entries.value));

const filteredEntries = computed(() => {
  const q = searchText.value.trim().toLowerCase();
  if (!q) return entries.value;
  return entries.value.filter(
    (item) => item.key.toLowerCase().includes(q) || item.value.toLowerCase().includes(q),
  );
});

const approvalPayloadState = computed<{ payload: Record<string, unknown> | null; error: string | null }>(() => {
  if (!editingKey.value) return { payload: null, error: null };
  const val = editValue.value.trim();
  if (!val) return { payload: null, error: 'Enter a non-empty sysctl value.' };
  try {
    const payload = buildHostSysctlApplyApprovalPayload({
      node_id: props.host.id,
      entries: [{ key: editingKey.value, value: val }],
      persist: editPersist.value,
    });
    return { payload, error: null };
  } catch (err) {
    return {
      payload: null,
      error: err instanceof Error ? err.message : 'Invalid sysctl parameters.',
    };
  }
});

const approvalUuidError = computed(() => validateOptionalApprovalUuid(approvalId.value));
const requireFourEyes = computed(() => !auth.canBypassFourEyes);

const canSubmitEdit = computed(
  () =>
    canWriteSysctl.value &&
    !applying.value &&
    Boolean(editingKey.value) &&
    Boolean(approvalPayloadState.value.payload) &&
    !approvalUuidError.value &&
    (!requireFourEyes.value || Boolean(approvalId.value.trim())),
);

function startEdit(entry: SysctlEntry): void {
  if (!canWriteSysctl.value || !entry.writable) return;
  editingKey.value = entry.key;
  editValue.value = entry.value;
  editPersist.value = true;
  approvalId.value = '';
  applyError.value = null;
  applySuccess.value = null;
}

function cancelPendingApply(): void {
  applyEpoch += 1;
  applyController?.abort();
  applyController = null;
  if (stepUpPending) {
    stepUpPending = false;
    app.cancelStepUp();
  }
  applying.value = false;
}

function cancelEdit(): void {
  cancelPendingApply();
  editingKey.value = null;
  editValue.value = '';
  approvalId.value = '';
  applyError.value = null;
}

async function fetchSysctl(): Promise<void> {
  if (!canReadSysctl.value) return;

  fetchEpoch += 1;
  const myEpoch = fetchEpoch;
  activeController?.abort();
  const ctrl = new AbortController();
  activeController = ctrl;

  loading.value = true;
  errorMessage.value = null;

  try {
    const res = await inspectHostSysctl(
      props.host.id,
      {
        prefix: selectedPrefix.value || undefined,
        search: searchText.value.trim() || undefined,
      },
      ctrl.signal,
    );
    if (myEpoch !== fetchEpoch || ctrl.signal.aborted) return;
    response.value = res.data;
  } catch (err) {
    if (isAbortError(err) || myEpoch !== fetchEpoch) return;
    errorMessage.value =
      err instanceof ApiError || err instanceof Error
        ? err.message
        : 'Failed to inspect sysctl parameters.';
  } finally {
    if (myEpoch === fetchEpoch) {
      loading.value = false;
      activeController = null;
    }
  }
}

async function handleApplySysctl(): Promise<void> {
  if (!canSubmitEdit.value || !editingKey.value) return;

  const targetNodeId = props.host.id;
  const targetHostname = props.host.hostname;
  const key = editingKey.value;
  const value = editValue.value.trim();
  const persist = editPersist.value;
  const approvalRequestId = approvalId.value.trim() || undefined;

  applyEpoch += 1;
  const myEpoch = applyEpoch;
  applyController?.abort();
  const ctrl = new AbortController();
  applyController = ctrl;

  applying.value = true;
  applyError.value = null;
  applySuccess.value = null;

  try {
    stepUpPending = true;
    const stepUpToken = await app.requestStepUp({
      action: ACTION_HOST_SYSCTL_WRITE,
      targetId: targetNodeId,
      actionSummary: `Apply sysctl ${key} = ${value} on ${targetHostname}`,
    });
    stepUpPending = false;
    if (!stepUpToken || myEpoch !== applyEpoch || ctrl.signal.aborted) {
      return;
    }
    const res = await applyHostSysctl(
      targetNodeId,
      {
        entries: [{ key, value }],
        persist,
      },
      {
        stepUpToken,
        approvalRequestId,
        signal: ctrl.signal,
      },
    );
    if (myEpoch !== applyEpoch || ctrl.signal.aborted) return;
    applySuccess.value = `Applied ${res.data.applied.map((a) => `${a.key}=${a.value}`).join(', ')} (${res.data.persisted ? `persisted to ${res.data.drop_in_path}` : 'runtime only'}).`;
    editingKey.value = null;
    approvalId.value = '';
    await fetchSysctl();
  } catch (err) {
    if (isAbortError(err) || myEpoch !== applyEpoch) return;
    applyError.value =
      err instanceof ApiError || err instanceof Error
        ? err.message
        : 'Failed to apply sysctl mutation.';
  } finally {
    stepUpPending = false;
    if (myEpoch === applyEpoch) {
      applying.value = false;
      applyController = null;
    }
  }
}

function selectPrefix(prefix: string): void {
  selectedPrefix.value = prefix;
  void fetchSysctl();
}

watch(
  () => [props.host.id, canReadSysctl.value] as const,
  ([_id, allowed]) => {
    fetchEpoch += 1;
    activeController?.abort();
    activeController = null;
    response.value = null;
    errorMessage.value = null;
    cancelEdit();
    applySuccess.value = null;
    if (allowed) {
      void fetchSysctl();
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  fetchEpoch += 1;
  activeController?.abort();
  activeController = null;
  cancelPendingApply();
});

function refresh(): void {
  void fetchSysctl();
}

defineExpose({ refresh });
</script>

<template>
  <section class="diag-panel" data-testid="host-sysctl-panel" aria-label="Kernel sysctl parameters">
    <div class="panel-head">
      <div>
        <h3 class="panel-title">Live Kernel Sysctl</h3>
        <p class="panel-sub">
          Inspect live <span class="font-mono">/proc/sys</span> parameters on
          <span class="font-mono text-[var(--text-primary)]">{{ host.hostname }}</span>
          <template v-if="response?.managed_file">
            · drop-in <span class="font-mono">{{ response.managed_file }}</span>
          </template>
        </p>
      </div>
      <button
        type="button"
        class="btn btn-secondary btn-sm"
        data-testid="sysctl-refresh-btn"
        :disabled="loading || !canReadSysctl"
        @click="fetchSysctl"
      >
        <span v-if="loading" class="spinner" aria-hidden="true" />
        <BaseIcon v-else name="refresh" :size="14" />
        <span>Refresh</span>
      </button>
    </div>

    <div v-if="!canReadSysctl" class="tone-banner-info" role="status">
      <BaseIcon name="lock" :size="15" />
      <span>Sysctl inspection requires <span class="font-mono">sysops:read</span> capability.</span>
    </div>

    <template v-else>
      <div
        v-if="response && !agentAllowsWrite"
        class="sysctl-lease-gate"
        data-testid="sysctl-readonly-agent-banner"
      >
        <AgentLeaseQuickBar
          :node-id="host.id"
          :hostname="host.hostname"
          :required-capabilities="[NODE_LEASE_CAPABILITY.SYSCTL_WRITE]"
          compact
        />
      </div>

      <div v-if="applySuccess" class="tone-banner-success" role="status" data-testid="sysctl-apply-success">
        <BaseIcon name="check-circle" :size="15" />
        <span>{{ applySuccess }}</span>
      </div>

      <div v-if="errorMessage" class="alert-banner" role="alert">
        <BaseIcon name="alert-circle" :size="15" />
        <span>{{ errorMessage }}</span>
      </div>

      <div class="toolbar card">
        <div class="prefix-pills" role="group" aria-label="Sysctl prefix filter">
          <button
            v-for="opt in SYSCTL_PREFIX_OPTIONS"
            :key="opt.id"
            type="button"
            class="prefix-pill font-mono"
            :class="{ 'is-active': selectedPrefix === opt.id }"
            :data-testid="`sysctl-prefix-${opt.id || 'all'}`"
            @click="selectPrefix(opt.id)"
          >
            {{ opt.label }}
          </button>
        </div>
        <div class="search-wrap">
          <input
            v-model="searchText"
            type="search"
            class="input font-mono"
            placeholder="Filter key or value..."
            data-testid="sysctl-search-input"
            @keyup.enter="fetchSysctl"
          />
        </div>
      </div>

      <div v-if="editingKey && canWriteSysctl" class="card edit-card" data-testid="sysctl-edit-drawer">
        <div class="edit-head">
          <div>
            <span class="field-label">Editing Writable Sysctl Parameter</span>
            <p class="font-mono text-sm font-semibold text-[var(--text-primary)] m-0">{{ editingKey }}</p>
          </div>
          <button type="button" class="btn btn-ghost btn-xs" @click="cancelEdit">Cancel</button>
        </div>

        <div class="edit-fields">
          <label class="field-group">
            <span class="field-label">New Value</span>
            <input
              v-model="editValue"
              type="text"
              class="input font-mono"
              autocomplete="off"
              data-testid="sysctl-edit-value-input"
              :disabled="applying"
            />
          </label>
          <label class="toggle-label">
            <input v-model="editPersist" type="checkbox" data-testid="sysctl-persist-checkbox" :disabled="applying" />
            <span>Persist in <span class="font-mono">{{ response?.managed_file || '/etc/sysctl.d/99-k8sagents-managed.conf' }}</span></span>
          </label>
        </div>

        <div v-if="approvalPayloadState.error" class="alert-banner" role="alert">
          <BaseIcon name="alert-circle" :size="14" />
          <span>{{ approvalPayloadState.error }}</span>
        </div>

        <FourEyesApprovalBar
          v-model="approvalId"
          :action-kind="ACTION_HOST_SYSCTL_WRITE"
          :target-id="host.id"
          :target-label="host.hostname"
          :payload="approvalPayloadState.payload"
          :mandatory="requireFourEyes"
          input-test-id="sysctl-approval-input"
          :disabled="applying"
        />

        <div v-if="applyError" class="alert-banner" role="alert" data-testid="sysctl-apply-error">
          <BaseIcon name="alert-circle" :size="14" />
          <span>{{ applyError }}</span>
        </div>

        <div class="edit-actions">
          <button
            type="button"
            class="btn btn-primary"
            data-testid="sysctl-apply-btn"
            :disabled="!canSubmitEdit"
            @click="handleApplySysctl"
          >
            <span v-if="applying" class="spinner" aria-hidden="true" />
            <BaseIcon v-else name="shield" :size="14" />
            <span>{{ applying ? 'Applying...' : 'Verify Step-Up & Apply Sysctl' }}</span>
          </button>
        </div>
      </div>

      <div class="card table-card">
        <div v-if="loading && !response" class="empty-hint">Loading sysctl parameters...</div>
        <div v-else-if="filteredEntries.length === 0" class="empty-hint">
          No sysctl entries matched the active prefix/search filter.
        </div>
        <div v-else class="table-scroll-wrapper">
          <table class="operational-table">
            <thead>
              <tr>
                <th>Parameter Key</th>
                <th>Current Value</th>
                <th>Flags</th>
                <th v-if="canWriteSysctl" class="col-action">Action</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="entry in filteredEntries" :key="entry.key">
                <td class="font-mono text-xs text-[var(--text-primary)]">{{ entry.key }}</td>
                <td class="font-mono text-xs text-[var(--text-secondary)] break-all">{{ entry.value }}</td>
                <td>
                  <div class="flag-row">
                    <span v-if="entry.managed" class="badge badge-sky">Managed</span>
                    <span class="badge" :class="entry.writable ? 'badge-emerald' : 'badge-neutral'">
                      {{ entry.writable ? 'Writable' : 'Read-Only' }}
                    </span>
                  </div>
                </td>
                <td v-if="canWriteSysctl" class="col-action">
                  <button
                    v-if="entry.writable"
                    type="button"
                    class="btn btn-secondary btn-xs"
                    :data-testid="`sysctl-edit-${entry.key}`"
                    @click="startEdit(entry)"
                  >
                    Edit
                  </button>
                  <span v-else class="text-xs text-[var(--text-muted)]">Locked</span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <div v-if="response" class="table-foot font-mono">
          <span>Showing {{ filteredEntries.length }} of {{ entries.length }} entries</span>
          <span>Collected {{ formatUtcTimestamp(response.collected_at) }}</span>
        </div>
      </div>
    </template>
  </section>
</template>

<style scoped>
.diag-panel { display: flex; flex-direction: column; gap: 12px; }
.panel-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.panel-title { font-size: var(--text-title-sm); font-weight: 600; color: var(--text-primary); margin: 0; }
.tone-banner-info, .tone-banner-warning, .tone-banner-success { display: flex; align-items: center; gap: 8px; padding: 10px 12px; border-radius: var(--rounded-md); font-size: var(--text-caption); }
.tone-banner-info { background: var(--bg-pill-sky); border: 1px solid var(--border-pill-sky); color: var(--fg-pill-sky); }
.tone-banner-warning { background: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); }
.tone-banner-success { background: var(--bg-pill-emerald); border: 1px solid var(--border-pill-emerald); color: var(--fg-pill-emerald); }
.panel-sub { font-size: var(--text-caption); color: var(--text-muted); margin: 2px 0 0; }
.toolbar { padding: 10px 14px; display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
.prefix-pills { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.prefix-pill {
  min-height: 30px;
  padding: 0 10px;
  border-radius: var(--rounded-md);
  border: 1px solid var(--color-border-subtle);
  background: var(--surface-2);
  color: var(--text-secondary);
  font-size: 12px;
  cursor: pointer;
}
.prefix-pill.is-active {
  background: var(--bg-pill-sky);
  border-color: var(--border-pill-sky);
  color: var(--fg-pill-sky);
}
.search-wrap { min-width: 200px; flex: 1 1 220px; max-width: 320px; }
.edit-card { padding: 14px; display: flex; flex-direction: column; gap: 12px; border-color: var(--border-pill-sky); }
.edit-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 10px; }
.edit-fields { display: flex; flex-direction: column; gap: 10px; }
.field-group { display: flex; flex-direction: column; gap: 4px; }
.toggle-label { display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-caption); color: var(--text-secondary); cursor: pointer; }
.edit-actions { display: flex; justify-content: flex-end; gap: 8px; }
.table-card { overflow: hidden; }
.table-scroll { overflow-x: auto; max-height: 440px; }
.flag-row { display: flex; gap: 6px; flex-wrap: wrap; }
.col-action { width: 96px; text-align: right; }
.table-foot { display: flex; justify-content: space-between; gap: 8px; flex-wrap: wrap; padding: 8px 14px; border-top: 1px solid var(--color-border-subtle); background: var(--surface-2); font-size: 11px; color: var(--text-muted); }
.empty-hint { padding: 20px; color: var(--text-muted); font-size: var(--text-body-sm); text-align: center; }
@media (max-width: 767px) {
  .prefix-pill, .btn { min-height: 44px; min-width: 44px; }
}
</style>
