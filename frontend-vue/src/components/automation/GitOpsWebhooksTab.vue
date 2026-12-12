<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, useId, watch } from 'vue';
import type { PlaybookDto } from '@/api/automation';
import {
  APPROVAL_UUID_REGEX,
  isFourEyesApprovalRequiredError,
  validateOptionalApprovalUuid,
} from '@/api/approvals';
import { useAuthStore } from '@/stores/authStore';
import {
  ACTION_GITOPS_DELETE_WEBHOOK,
  ACTION_GITOPS_SYNC,
  GITOPS_TARGET_KIND,
  buildGitOpsDeleteWebhookApprovalPayload,
  buildGitopsIngestPath,
  buildGitopsSyncApprovalHelper,
  computeRawPayloadSha256Hex,
  deleteGitOpsWebhook,
  executeGitOpsWebhook,
  listGitOpsWebhooks,
  validateSha256Hex,
  type GitopsWebhookDto,
} from '@/api/m6Gov';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CompactSummaryStrip, { type SummaryStripItem } from '@/components/common/CompactSummaryStrip.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import CreateGitOpsWebhookModal from '@/components/automation/CreateGitOpsWebhookModal.vue';
import { computeRatioPct, formatRelativeTime, formatUtcTimestamp, isAbortError } from '@/utils/format';
import { PAGE_SELECT_UI } from '@/utils/selectUi';

const props = defineProps<{
  isAdmin: boolean;
  isOperatorOrHigher: boolean;
  workspaceId: string;
  playbooks: PlaybookDto[];
}>();

const TARGET_KIND_FILTER_ITEMS: { label: string; value: string }[] = [
  { label: 'All Target Kinds', value: 'all' },
  { label: 'Typed Playbook', value: GITOPS_TARGET_KIND.PLAYBOOK },
  { label: 'Docker Stack', value: GITOPS_TARGET_KIND.DOCKER_STACK },
  { label: 'K8s Cluster', value: GITOPS_TARGET_KIND.K8S_CLUSTER },
];

const auth = useAuthStore();
const execTitleId = `gitops-exec-title-${useId()}`;
const execShaId = `gitops-exec-sha-${useId()}`;
const execRawId = `gitops-exec-raw-${useId()}`;
const deleteTitleId = `gitops-del-title-${useId()}`;

const webhooks = ref<GitopsWebhookDto[]>([]);
const loading = ref(true);
const busyId = ref<string | null>(null);
const errorMessage = ref<string | null>(null);
const actionNotice = ref<string | null>(null);
const search = ref('');
const targetKindFilter = ref<string>('all');
const createModalOpen = ref(false);

const executingWebhook = ref<GitopsWebhookDto | null>(null);
const payloadShaInput = ref('');
const approvalIdInput = ref('');
const rawPayloadHelper = ref('');
const execSubmitting = ref(false);
const execError = ref<string | null>(null);

const deletingWebhook = ref<GitopsWebhookDto | null>(null);
const deleteApprovalId = ref('');
const deleteSubmitting = ref(false);
const deleteError = ref<string | null>(null);

let controller: AbortController | null = null;
let loadEpoch = 0;

const asWebhook = (row: Record<string, unknown>): GitopsWebhookDto =>
  row as unknown as GitopsWebhookDto;

const columns: TableColumn[] = [
  { key: 'name', label: 'Webhook Endpoint' },
  { key: 'target', label: 'Target' },
  { key: 'path', label: 'Ingest Path', mono: true },
  { key: 'policy', label: 'Approval Gate' },
  { key: 'status', label: 'Status' },
  { key: 'delivery', label: 'Last Delivery', mono: true },
  { key: 'actions', label: 'Actions', align: 'right' },
];

const summaryItems = computed<SummaryStripItem[]>(() => {
  const total = webhooks.value.length;
  const enabledCount = webhooks.value.filter((w) => w.is_enabled).length;
  const disabledCount = total - enabledCount;
  const protectedCount = webhooks.value.filter((w) => w.require_approval).length;
  const erroredCount = webhooks.value.filter((w) => Boolean(w.last_error)).length;
  return [
    {
      key: 'total',
      label: 'Webhooks',
      value: total,
      tone: 'neutral',
      icon: 'webhook',
    },
    {
      key: 'enabled',
      label: 'Enabled',
      value: `${enabledCount} / ${total}`,
      tone: enabledCount > 0 ? 'success' : 'neutral',
      icon: 'zap',
      ...(disabledCount > 0 ? { subtitle: `${disabledCount} disabled` } : {}),
      ratioTone: 'emerald',
      ...(total > 0 ? { ratio: computeRatioPct(enabledCount, total) } : {}),
    },
    {
      key: 'four_eyes',
      label: '4-Eyes Protected',
      value: protectedCount,
      tone: 'neutral',
      icon: 'shield',
      ratioTone: 'sky',
      ...(total > 0 ? { ratio: computeRatioPct(protectedCount, total) } : {}),
    },
    {
      key: 'errors',
      label: 'Delivery Errors',
      value: erroredCount,
      tone: erroredCount > 0 ? 'danger' : 'neutral',
      pill: erroredCount > 0,
      icon: 'alert-triangle',
      ...(erroredCount > 0 ? { subtitle: `${erroredCount} delivery error${erroredCount === 1 ? '' : 's'}` } : {}),
    },
  ];
});

const filteredWebhooks = computed(() => {
  const q = search.value.trim().toLowerCase();
  return webhooks.value.filter((wh) => {
    if (targetKindFilter.value !== 'all' && wh.target_kind !== targetKindFilter.value) return false;
    return (
      !q ||
      wh.name.toLowerCase().includes(q) ||
      wh.target_kind.toLowerCase().includes(q) ||
      wh.target_id.toLowerCase().includes(q)
    );
  });
});

function targetKindLabel(kind: string): string {
  switch (kind) {
    case GITOPS_TARGET_KIND.DOCKER_STACK:
      return 'Docker Stack';
    case GITOPS_TARGET_KIND.K8S_CLUSTER:
      return 'K8s Cluster';
    case GITOPS_TARGET_KIND.PLAYBOOK:
      return 'Playbook';
    default:
      return kind;
  }
}

function targetKindBadgeClass(kind: string): string {
  switch (kind) {
    case GITOPS_TARGET_KIND.K8S_CLUSTER:
      return 'badge-k8s';
    case GITOPS_TARGET_KIND.DOCKER_STACK:
      return 'badge-docker';
    default:
      return 'badge-neutral';
  }
}

function ingestPath(wh: GitopsWebhookDto): string {
  return buildGitopsIngestPath(wh.workspace_id || props.workspaceId, wh.id);
}

async function loadWebhooks(): Promise<void> {
  loadEpoch += 1;
  const myEpoch = loadEpoch;
  controller?.abort();
  const ctrl = new AbortController();
  controller = ctrl;
  loading.value = true;
  errorMessage.value = null;

  try {
    const res = await listGitOpsWebhooks(ctrl.signal);
    if (myEpoch !== loadEpoch || ctrl.signal.aborted) return;
    webhooks.value = Array.isArray(res.data) ? res.data : [];
  } catch (err) {
    if (isAbortError(err) || myEpoch !== loadEpoch) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to load GitOps webhooks.';
  } finally {
    if (myEpoch === loadEpoch) {
      loading.value = false;
    }
  }
}

async function handleDeleteWebhook(wh: GitopsWebhookDto): Promise<void> {
  if (!props.isAdmin || busyId.value === wh.id) return;
  busyId.value = wh.id;
  errorMessage.value = null;
  try {
    await deleteGitOpsWebhook(wh.id);
    webhooks.value = webhooks.value.filter((item) => item.id !== wh.id);
    actionNotice.value = `Deleted GitOps webhook "${wh.name}".`;
  } catch (err) {
    if (isFourEyesApprovalRequiredError(err)) {
      deletingWebhook.value = wh;
      deleteApprovalId.value = '';
      deleteError.value =
        err instanceof Error ? err.message : '4-Eyes approval required to delete this GitOps webhook.';
      return;
    }
    errorMessage.value = err instanceof Error ? err.message : 'Failed to delete GitOps webhook.';
  } finally {
    busyId.value = null;
  }
}

const deleteApprovalPayload = computed(() =>
  deletingWebhook.value
    ? buildGitOpsDeleteWebhookApprovalPayload({
        targetId: deletingWebhook.value.target_id,
        targetKind: deletingWebhook.value.target_kind,
        webhookId: deletingWebhook.value.id,
      })
    : null,
);

const deleteValidationError = computed<string | null>(() => {
  if (!deletingWebhook.value) return null;
  if (!APPROVAL_UUID_REGEX.test(deleteApprovalId.value.trim())) {
    return 'Approved X-Approval-Request-Id UUID is required for gitops.delete_webhook.';
  }
  return null;
});

function closeDeleteModal(): void {
  if (deleteSubmitting.value) return;
  deletingWebhook.value = null;
  deleteApprovalId.value = '';
  deleteError.value = null;
}

async function submitApprovedDelete(): Promise<void> {
  const target = deletingWebhook.value;
  if (!target || !props.isAdmin || deleteValidationError.value || deleteSubmitting.value) return;
  deleteSubmitting.value = true;
  deleteError.value = null;
  try {
    await deleteGitOpsWebhook(target.id, deleteApprovalId.value.trim());
    webhooks.value = webhooks.value.filter((item) => item.id !== target.id);
    actionNotice.value = `Deleted GitOps webhook "${target.name}".`;
    deletingWebhook.value = null;
    deleteApprovalId.value = '';
  } catch (err) {
    deleteError.value = err instanceof Error ? err.message : 'Failed to delete GitOps webhook.';
  } finally {
    deleteSubmitting.value = false;
  }
}

function openExecuteModal(wh: GitopsWebhookDto): void {
  executingWebhook.value = wh;
  payloadShaInput.value = '';
  approvalIdInput.value = '';
  rawPayloadHelper.value = '';
  execError.value = null;
}

function closeExecuteModal(): void {
  if (execSubmitting.value) return;
  executingWebhook.value = null;
  execError.value = null;
}

async function computeDigestFromRaw(): Promise<void> {
  if (!rawPayloadHelper.value) return;
  const digest = await computeRawPayloadSha256Hex(rawPayloadHelper.value);
  if (digest) {
    payloadShaInput.value = digest;
    execError.value = null;
  }
}

const execValidationError = computed<string | null>(() => {
  const sha = validateSha256Hex(payloadShaInput.value);
  if (!sha.ok) return sha.error;
  if (auth.canBypassFourEyes) {
    return validateOptionalApprovalUuid(approvalIdInput.value);
  }
  if (!APPROVAL_UUID_REGEX.test(approvalIdInput.value.trim())) {
    return 'Approved X-Approval-Request-Id UUID is required for gitops.sync execution.';
  }
  return null;
});

const syncHelperJson = computed(() => {
  if (!executingWebhook.value) return '';
  const sha = validateSha256Hex(payloadShaInput.value);
  return JSON.stringify(
    buildGitopsSyncApprovalHelper(
      executingWebhook.value.id,
      sha.ok ? sha.value : '<64-char-sha256>',
    ),
  );
});

const validPayloadSha = computed<string | null>(() => {
  const sha = validateSha256Hex(payloadShaInput.value);
  return sha.ok ? sha.value : null;
});

async function submitExecuteSync(): Promise<void> {
  if (!executingWebhook.value || execValidationError.value || execSubmitting.value) return;
  execSubmitting.value = true;
  execError.value = null;
  const target = executingWebhook.value;
  try {
    const res = await executeGitOpsWebhook(
      target.id,
      payloadShaInput.value,
      approvalIdInput.value.trim() || undefined,
    );
    actionNotice.value = `Executed GitOps sync for "${target.name}" (${res.data.status}).`;
    executingWebhook.value = null;
    await loadWebhooks();
  } catch (err) {
    execError.value = err instanceof Error ? err.message : 'Failed to execute approved GitOps sync.';
  } finally {
    execSubmitting.value = false;
  }
}

watch(
  () => props.workspaceId,
  (nextWs, prevWs) => {
    if (!nextWs || nextWs === prevWs) return;
    deletingWebhook.value = null;
    deleteApprovalId.value = '';
    deleteError.value = null;
    void loadWebhooks();
  },
);

onMounted(() => void loadWebhooks());
onUnmounted(() => {
  loadEpoch += 1;
  controller?.abort();
});

defineExpose({ loadWebhooks });
</script>

<template>
  <div class="gitops-stack">
    <div v-if="actionNotice" class="notice-banner" role="status">
      <span>{{ actionNotice }}</span>
      <button type="button" class="btn btn-ghost btn-xs" @click="actionNotice = null">Dismiss</button>
    </div>

    <div v-if="errorMessage" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" />
      <span class="err-copy">{{ errorMessage }}</span>
      <button type="button" class="btn btn-secondary btn-xs" @click="loadWebhooks">Retry</button>
    </div>

    <CompactSummaryStrip :items="summaryItems" />

    <FilterToolbar
      v-model:search="search"
      search-placeholder="Search GitOps webhooks by name or target..."
    >
      <template #filters>
        <USelect
          v-model="targetKindFilter"
          :items="TARGET_KIND_FILTER_ITEMS"
          value-key="value"
          label-key="label"
          size="sm"
          class="kind-sel"
          :ui="{ ...PAGE_SELECT_UI }"
          aria-label="Target kind filter"
          data-testid="gitops-kind-filter"
        />
      </template>
      <template #actions>
        <button
          v-if="isAdmin"
          type="button"
          class="btn btn-primary btn-sm"
          data-testid="gitops-create-btn"
          @click="createModalOpen = true"
        >
          <BaseIcon name="plus" :size="14" />
          <span>Create Webhook</span>
        </button>
      </template>
    </FilterToolbar>

    <OperationalTable
      :columns="columns"
      :rows="(filteredWebhooks as unknown as Record<string, unknown>[])"
      :loading="loading"
      :error="errorMessage"
      @retry="loadWebhooks"
    >
      <template #empty>
        <EmptyState
          icon="webhook"
          title="No GitOps webhooks configured"
          description="Create an HMAC webhook to trigger automated syncs."
        >
          <template v-if="isAdmin" #actions>
            <button type="button" class="btn btn-secondary btn-sm" @click="createModalOpen = true">
              Create First Webhook
            </button>
          </template>
        </EmptyState>
      </template>

      <template #cell-name="{ row }">
        <div class="cell-col">
          <span class="font-semibold">{{ asWebhook(row).name }}</span>
          <span v-if="asWebhook(row).last_error" class="err-sub-copy">
            {{ asWebhook(row).last_error }}
          </span>
        </div>
      </template>

      <template #cell-target="{ row }">
        <div class="cell-col">
          <span class="badge" :class="targetKindBadgeClass(asWebhook(row).target_kind)">
            {{ targetKindLabel(asWebhook(row).target_kind) }}
          </span>
          <span class="sub-copy font-mono">{{ asWebhook(row).target_id.slice(0, 8) }}</span>
        </div>
      </template>

      <template #cell-path="{ row }">
        <div class="path-copy-wrap">
          <span class="sub-copy font-mono" :title="ingestPath(asWebhook(row))">
            …/{{ asWebhook(row).id.slice(0, 8) }}/ingest
          </span>
          <CopyButton
            :value="ingestPath(asWebhook(row))"
            size="xs"
            aria-label="Copy webhook ingest path"
          />
        </div>
      </template>

      <template #cell-policy="{ row }">
        <span class="badge" :class="asWebhook(row).require_approval ? 'badge-amber' : 'badge-neutral'">
          {{ asWebhook(row).require_approval ? '4-Eyes Required' : 'HMAC Only' }}
        </span>
      </template>

      <template #cell-status="{ row }">
        <StatusDot
          :status="asWebhook(row).is_enabled ? 'online' : 'offline'"
          :label="asWebhook(row).is_enabled ? 'Enabled' : 'Disabled'"
        />
      </template>

      <template #cell-delivery="{ row }">
        <div class="cell-col">
          <span class="font-mono">{{ asWebhook(row).last_status ?? 'Idle' }}</span>
          <span class="sub-copy font-mono">
            {{
              asWebhook(row).last_delivery_at
                ? formatRelativeTime(asWebhook(row).last_delivery_at)
                : 'Never delivered'
            }}
          </span>
        </div>
      </template>

      <template #cell-actions="{ row }">
        <div class="row-actions">
          <button
            v-if="isOperatorOrHigher"
            type="button"
            class="btn btn-secondary btn-xs"
            :data-testid="`gitops-execute-${asWebhook(row).id}`"
            :disabled="!asWebhook(row).is_enabled || busyId === asWebhook(row).id"
            @click="openExecuteModal(asWebhook(row))"
          >
            Execute Approved Sync
          </button>
          <button
            v-if="isAdmin"
            type="button"
            class="btn btn-danger btn-xs"
            :data-testid="`gitops-delete-${asWebhook(row).id}`"
            :disabled="busyId === asWebhook(row).id"
            @click="handleDeleteWebhook(asWebhook(row))"
          >
            Delete
          </button>
        </div>
      </template>

      <template #mobile-card="{ row }">
        <div class="m-head">
          <span class="font-semibold m-title">{{ asWebhook(row).name }}</span>
          <span class="badge" :class="targetKindBadgeClass(asWebhook(row).target_kind)">
            {{ targetKindLabel(asWebhook(row).target_kind) }}
          </span>
        </div>
        <div class="path-copy-wrap">
          <span class="sub-copy font-mono">{{ ingestPath(asWebhook(row)) }}</span>
          <CopyButton :value="ingestPath(asWebhook(row))" size="xs" aria-label="Copy ingest path" />
        </div>
        <div class="m-meta">
          <StatusDot
            :status="asWebhook(row).is_enabled ? 'online' : 'offline'"
            :label="asWebhook(row).is_enabled ? 'Enabled' : 'Disabled'"
          />
          <span>{{ asWebhook(row).require_approval ? '4-Eyes Required' : 'HMAC Only' }}</span>
          <span v-if="asWebhook(row).last_delivery_at">
            {{ formatUtcTimestamp(asWebhook(row).last_delivery_at) }}
          </span>
        </div>
        <div class="row-actions mobile-actions m-actions">
          <button
            v-if="isOperatorOrHigher"
            type="button"
            class="btn btn-secondary btn-xs"
            :disabled="!asWebhook(row).is_enabled"
            @click="openExecuteModal(asWebhook(row))"
          >
            Execute Approved Sync
          </button>
          <button
            v-if="isAdmin"
            type="button"
            class="btn btn-danger btn-xs"
            :disabled="busyId === asWebhook(row).id"
            @click="handleDeleteWebhook(asWebhook(row))"
          >
            Delete
          </button>
        </div>
      </template>
    </OperationalTable>

    <CreateGitOpsWebhookModal
      :open="createModalOpen"
      :workspace-id="workspaceId"
      :playbooks="playbooks"
      @close="createModalOpen = false"
      @created="actionNotice = `Created GitOps webhook '${$event.name}'.`; void loadWebhooks()"
    />

    <Teleport to="body">
      <div v-if="executingWebhook" class="modal-backdrop" @click.self="closeExecuteModal">
        <section class="modal-dialog exec-modal" role="dialog" aria-modal="true" :aria-labelledby="execTitleId">
          <header class="modal-head">
            <h2 :id="execTitleId" class="modal-title">Execute Approved GitOps Sync</h2>
            <button type="button" class="btn btn-ghost btn-xs icon-btn" aria-label="Close modal" @click="closeExecuteModal">
              <BaseIcon name="x" :size="16" />
            </button>
          </header>

          <div v-if="execError" class="alert-banner modal-alert" role="alert">
            <BaseIcon name="alert-circle" :size="16" />
            <span>{{ execError }}</span>
          </div>

          <form class="exec-form" data-testid="gitops-exec-form" @submit.prevent="submitExecuteSync">
            <div class="helper-box">
              <div class="reveal-head">
                <span class="field-label">4-Eyes Binding (gitops.sync)</span>
                <CopyButton :value="syncHelperJson" size="xs" label="Copy" />
              </div>
              <code class="helper-code font-mono">{{ syncHelperJson }}</code>
            </div>

            <div class="field-group">
              <label :for="execRawId" class="field-label">Optional Raw Payload (Compute SHA-256)</label>
              <div class="raw-row">
                <input
                  :id="execRawId"
                  v-model="rawPayloadHelper"
                  type="text"
                  class="input font-mono"
                  placeholder='{"ref":"refs/heads/main"}'
                />
                <button type="button" class="btn btn-secondary" @click="computeDigestFromRaw">
                  Hash
                </button>
              </div>
            </div>

            <div class="field-group">
              <label :for="execShaId" class="field-label">Payload SHA-256 (64 hex chars)</label>
              <input
                :id="execShaId"
                v-model="payloadShaInput"
                data-testid="gitops-exec-sha-input"
                type="text"
                class="input font-mono"
                maxlength="64"
                placeholder="64 lowercase hex characters"
                required
              />
            </div>

            <FourEyesApprovalBar
              v-model="approvalIdInput"
              :action-kind="ACTION_GITOPS_SYNC"
              :target-id="executingWebhook.id"
              :target-label="executingWebhook.name"
              :payload-sha256="validPayloadSha"
              :mandatory="true"
              :reason="`GitOps sync for ${executingWebhook.name}`"
              input-test-id="gitops-exec-approval-input"
              queue-btn-test-id="gitops-queue-approval-btn"
              toggle-helper-test-id="gitops-toggle-helper"
              :disabled="execSubmitting || !validPayloadSha"
            />

            <p v-if="execValidationError" class="field-err" role="alert">{{ execValidationError }}</p>

            <footer class="modal-foot">
              <button type="button" class="btn btn-secondary" :disabled="execSubmitting" @click="closeExecuteModal">
                Cancel
              </button>
              <button
                type="submit"
                class="btn btn-primary"
                data-testid="gitops-exec-submit-btn"
                :disabled="execSubmitting || Boolean(execValidationError)"
              >
                <span v-if="execSubmitting" class="spinner" aria-hidden="true" />
                <span>Execute Sync</span>
              </button>
            </footer>
          </form>
        </section>
      </div>
    </Teleport>

    <Teleport to="body">
      <div
        v-if="deletingWebhook"
        class="modal-backdrop"
        data-testid="gitops-delete-approval-modal"
        @click.self="closeDeleteModal"
      >
        <section class="modal-dialog exec-modal" role="dialog" aria-modal="true" :aria-labelledby="deleteTitleId">
          <header class="modal-head">
            <h2 :id="deleteTitleId" class="modal-title">Delete GitOps Webhook (4-Eyes Approval)</h2>
            <button type="button" class="btn btn-ghost btn-xs icon-btn" aria-label="Close modal" @click="closeDeleteModal">
              <BaseIcon name="x" :size="16" />
            </button>
          </header>

          <div v-if="deleteError" class="alert-banner modal-alert" role="alert">
            <BaseIcon name="alert-circle" :size="16" />
            <span>{{ deleteError }}</span>
          </div>

          <form class="exec-form" data-testid="gitops-delete-form" @submit.prevent="submitApprovedDelete">
            <p class="sub-copy">
              Deleting <strong>{{ deletingWebhook.name }}</strong> requires an approved 4-Eyes change request bound to this webhook.
            </p>

            <FourEyesApprovalBar
              v-model="deleteApprovalId"
              :action-kind="ACTION_GITOPS_DELETE_WEBHOOK"
              :target-id="deletingWebhook.id"
              :target-label="deletingWebhook.name"
              :payload="deleteApprovalPayload"
              :mandatory="true"
              :allow-solo-bypass="false"
              :reason="`Delete GitOps webhook ${deletingWebhook.name}`"
              input-test-id="gitops-delete-approval-input"
              queue-btn-test-id="gitops-delete-queue-approval-btn"
              toggle-helper-test-id="gitops-delete-toggle-helper"
              :disabled="deleteSubmitting"
            />

            <p v-if="deleteValidationError" class="field-err" role="alert">{{ deleteValidationError }}</p>

            <footer class="modal-foot">
              <button type="button" class="btn btn-secondary" :disabled="deleteSubmitting" @click="closeDeleteModal">
                Cancel
              </button>
              <button
                type="submit"
                class="btn btn-danger"
                data-testid="gitops-delete-confirm-btn"
                :disabled="deleteSubmitting || Boolean(deleteValidationError)"
              >
                <span v-if="deleteSubmitting" class="spinner" aria-hidden="true" />
                <span>Confirm Delete</span>
              </button>
            </footer>
          </form>
        </section>
      </div>
    </Teleport>
  </div>
</template>

<style scoped>
.gitops-stack { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.kind-sel { width: auto; min-width: 150px; max-width: 100%; }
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
.cell-col { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.sub-copy { font-size: 11px; color: var(--text-muted); overflow-wrap: anywhere; }
.err-sub-copy { font-size: 11px; color: var(--color-status-offline); overflow-wrap: anywhere; }
.path-copy-wrap { display: inline-flex; align-items: center; gap: 8px; min-width: 0; }
.row-actions { display: inline-flex; align-items: center; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
.m-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; min-width: 0; }
.m-title { min-width: 0; overflow-wrap: anywhere; }
.m-meta { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 12px; font-size: var(--text-caption); color: var(--text-secondary); min-width: 0; }
.m-actions { justify-content: flex-start; }
.exec-modal { width: min(520px, 100%); }
.modal-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.modal-alert { margin-top: 12px; }
.exec-form { margin-top: 16px; display: flex; flex-direction: column; gap: 12px; }
.helper-box {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 12px;
  border-radius: var(--rounded-lg);
  background-color: var(--surface-2);
  border: 1px solid var(--color-border-subtle);
  box-shadow: var(--shadow-card-specular);
}
.reveal-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.helper-code { font-size: 11px; color: var(--text-primary); word-break: break-all; }
.raw-row { display: flex; align-items: center; gap: 8px; }
.field-err { margin: 0; font-size: var(--text-caption); color: var(--color-status-offline); }
.modal-foot { display: flex; align-items: center; justify-content: flex-end; gap: 8px; flex-wrap: wrap; padding-top: 8px; }
</style>
