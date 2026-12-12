<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import {
  isFourEyesApprovalRequiredError,
  validateOptionalApprovalUuid,
} from '@/api/approvals';
import {
  ACTION_GIT_PROVIDER_DELETE,
  buildGitProviderDeleteApprovalPayload,
  buildGitWebhookIngestUrl,
  deleteGitProvider,
  gitProviderKindBadgeClass,
  gitProviderKindLabel,
  verifyGitProvider,
  type GitProviderDto,
  type VerifyGitProviderResponse,
} from '@/api/gitHub';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import { formatRelativeTime, isAbortError } from '@/utils/format';

const props = defineProps<{
  providers: GitProviderDto[];
  loading: boolean;
  error: string | null;
  canManage: boolean;
  revealedSecret: { providerName: string; secret: string; ingestUrl: string } | null;
}>();

const emit = defineEmits<{
  retry: [];
  create: [];
  edit: [provider: GitProviderDto];
  deleted: [id: string];
  verified: [result: VerifyGitProviderResponse];
  dismissSecret: [];
}>();

const auth = useAuthStore();
const uid = useId();
const deleteTitleId = `git-prov-del-title-${uid}`;

const verifyingId = ref<string | null>(null);
const actionError = ref<string | null>(null);
const actionNotice = ref<string | null>(null);

const deletingProvider = ref<GitProviderDto | null>(null);
const deleteApprovalId = ref('');
const deleteForceFourEyes = ref(false);
const deleteSubmitting = ref(false);
const deleteError = ref<string | null>(null);

let activeController: AbortController | null = null;

const asProvider = (row: Record<string, unknown>): GitProviderDto =>
  row as unknown as GitProviderDto;

const columns: TableColumn[] = [
  { key: 'name', label: 'Provider', sortable: true },
  { key: 'account', label: 'Account & Health' },
  { key: 'webhook', label: 'Webhook Ingest URL', mono: true },
  { key: 'verified', label: 'Last Verified', mono: true },
  { key: 'actions', label: 'Actions', align: 'right' },
];

const deleteApprovalPayload = computed(() =>
  deletingProvider.value
    ? buildGitProviderDeleteApprovalPayload({
        provider_id: deletingProvider.value.id,
        name: deletingProvider.value.name,
      })
    : null,
);

const deleteApprovalError = computed(() => validateOptionalApprovalUuid(deleteApprovalId.value));

function fullIngestUrl(provider: GitProviderDto): string {
  const origin = typeof window !== 'undefined' ? window.location.origin : '';
  return buildGitWebhookIngestUrl(origin, provider.webhook_ingest_path);
}

function providerHealthStatus(provider: GitProviderDto): {
  status: string;
  label: string;
  variant: 'online' | 'offline' | 'neutral';
} {
  if (provider.last_error) {
    return { status: 'error', label: 'Error', variant: 'offline' };
  }
  if (provider.last_verified_at) {
    return { status: 'verified', label: 'Verified', variant: 'online' };
  }
  return { status: 'unverified', label: 'Unverified', variant: 'neutral' };
}

async function handleVerify(provider: GitProviderDto): Promise<void> {
  if (!props.canManage || verifyingId.value) return;
  activeController?.abort();
  const ctrl = new AbortController();
  activeController = ctrl;
  verifyingId.value = provider.id;
  actionError.value = null;
  actionNotice.value = null;

  try {
    const res = await verifyGitProvider(provider.id, ctrl.signal);
    if (ctrl.signal.aborted) return;
    emit('verified', res.data);
    if (res.data.reachable) {
      const loginSuffix = res.data.account_login ? ` as ${res.data.account_login}` : '';
      actionNotice.value = `Verified ${provider.name}${loginSuffix} (${res.data.latency_ms} ms).`;
    } else {
      actionError.value =
        res.data.error || `Verification failed for ${provider.name} — check PAT and API Base URL.`;
    }
  } catch (err) {
    if (isAbortError(err)) return;
    actionError.value =
      err instanceof Error ? err.message : `Failed to verify ${provider.name}.`;
  } finally {
    if (activeController === ctrl) {
      activeController = null;
    }
    verifyingId.value = null;
  }
}

function openDeleteModal(provider: GitProviderDto): void {
  deletingProvider.value = provider;
  deleteApprovalId.value = '';
  deleteForceFourEyes.value = false;
  deleteError.value = null;
}

function closeDeleteModal(): void {
  if (deleteSubmitting.value) return;
  deletingProvider.value = null;
  deleteApprovalId.value = '';
  deleteError.value = null;
}

async function confirmDelete(): Promise<void> {
  const target = deletingProvider.value;
  if (!target || deleteSubmitting.value || deleteApprovalError.value) return;
  activeController?.abort();
  const ctrl = new AbortController();
  activeController = ctrl;
  deleteSubmitting.value = true;
  deleteError.value = null;

  try {
    await deleteGitProvider(target.id, {
      approvalRequestId: deleteApprovalId.value.trim() || undefined,
      signal: ctrl.signal,
    });
    if (ctrl.signal.aborted) return;
    const deletedId = target.id;
    deletingProvider.value = null;
    deleteApprovalId.value = '';
    actionNotice.value = `Deleted Git provider "${target.name}".`;
    emit('deleted', deletedId);
  } catch (err) {
    if (isAbortError(err)) return;
    if (isFourEyesApprovalRequiredError(err)) {
      deleteForceFourEyes.value = true;
    }
    deleteError.value =
      err instanceof Error ? err.message : 'Failed to delete Git provider.';
  } finally {
    if (activeController === ctrl) {
      activeController = null;
    }
    deleteSubmitting.value = false;
  }
}

watch(
  () => auth.workspaceId,
  () => {
    activeController?.abort();
    activeController = null;
    verifyingId.value = null;
    deletingProvider.value = null;
    actionError.value = null;
    actionNotice.value = null;
  },
);

function onDeleteKeydown(event: KeyboardEvent): void {
  if (!deletingProvider.value || event.key !== 'Escape') return;
  if (document.body.querySelector('.stepup-backdrop')) return;
  event.preventDefault();
  closeDeleteModal();
}

watch(deletingProvider, (current) => {
  if (current) {
    window.addEventListener('keydown', onDeleteKeydown);
  } else {
    window.removeEventListener('keydown', onDeleteKeydown);
  }
});

onUnmounted(() => {
  window.removeEventListener('keydown', onDeleteKeydown);
  activeController?.abort();
  activeController = null;
});
</script>

<template>
  <section class="providers-tab" aria-label="Git Providers">
    <div
      v-if="revealedSecret"
      class="secret-banner"
      role="status"
      data-testid="git-webhook-secret-banner"
    >
      <div class="secret-banner-head">
        <div class="secret-banner-title">
          <BaseIcon name="key-round" :size="15" />
          <strong>One-Time Webhook Signing Secret — {{ revealedSecret.providerName }}</strong>
        </div>
        <button
          type="button"
          class="btn btn-ghost btn-xs"
          data-testid="dismiss-webhook-secret-btn"
          @click="emit('dismissSecret')"
        >
          Dismiss
        </button>
      </div>
      <p class="secret-banner-copy">
        Copy and store this HMAC signing secret now. It will not be shown again once dismissed.
      </p>
      <div class="secret-row">
        <span class="secret-label font-mono">Secret</span>
        <code class="secret-code font-mono">{{ revealedSecret.secret }}</code>
        <CopyButton :value="revealedSecret.secret" label="Copy Secret" size="xs" />
      </div>
      <div class="secret-row">
        <span class="secret-label font-mono">Ingest URL</span>
        <code class="secret-code font-mono">{{ revealedSecret.ingestUrl }}</code>
        <CopyButton :value="revealedSecret.ingestUrl" label="Copy URL" size="xs" />
      </div>
    </div>

    <div v-if="actionNotice" class="notice-banner" role="status">
      <BaseIcon name="check-circle" :size="15" />
      <span>{{ actionNotice }}</span>
    </div>

    <div v-if="actionError" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="15" />
      <span>{{ actionError }}</span>
    </div>

    <OperationalTable
      :columns="columns"
      :rows="providers as unknown as Record<string, unknown>[]"
      :loading="loading"
      :error="error"
      empty-title="No Git providers connected"
      empty-description="Connect GitHub, GitLab, or Gitea to browse repositories, register HMAC webhooks, and audit commit-to-deploy traceability."
      @retry="emit('retry')"
    >
      <template v-if="canManage" #empty-actions>
        <button type="button" class="btn btn-primary btn-sm" @click="emit('create')">
          <BaseIcon name="plus" :size="14" />
          <span>Connect Provider</span>
        </button>
      </template>

      <template #cell-name="{ row }">
        <div class="provider-cell">
          <div class="provider-title-row">
            <span class="font-medium text-[var(--text-primary)]">{{ asProvider(row).name }}</span>
            <span class="badge" :class="gitProviderKindBadgeClass(asProvider(row).provider_kind)">
              {{ gitProviderKindLabel(asProvider(row).provider_kind) }}
            </span>
          </div>
          <span class="font-mono text-[11px] text-[var(--text-muted)] truncate">
            {{ asProvider(row).api_base_url }}
          </span>
        </div>
      </template>

      <template #cell-account="{ row }">
        <div class="provider-cell">
          <div class="provider-title-row">
            <StatusDot
              :status="providerHealthStatus(asProvider(row)).status"
              :label="providerHealthStatus(asProvider(row)).label"
              :variant="providerHealthStatus(asProvider(row)).variant"
            />
            <span v-if="asProvider(row).account_login" class="font-mono text-xs text-[var(--text-secondary)]">
              @{{ asProvider(row).account_login }}
            </span>
          </div>
          <span
            v-if="asProvider(row).last_error"
            class="text-[11px] text-[var(--color-status-offline)] truncate"
            :title="asProvider(row).last_error ?? undefined"
          >
            {{ asProvider(row).last_error }}
          </span>
        </div>
      </template>

      <template #cell-webhook="{ row }">
        <div class="webhook-url-cell">
          <code class="webhook-path font-mono" :title="fullIngestUrl(asProvider(row))">
            {{ asProvider(row).webhook_ingest_path }}
          </code>
          <CopyButton
            :value="fullIngestUrl(asProvider(row))"
            size="xs"
            aria-label="Copy webhook ingest URL"
          />
        </div>
      </template>

      <template #cell-verified="{ row }">
        <span class="text-xs text-[var(--text-secondary)]">
          {{ formatRelativeTime(asProvider(row).last_verified_at) }}
        </span>
      </template>

      <template #cell-actions="{ row }">
        <div v-if="canManage" class="row-actions">
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            :disabled="Boolean(verifyingId)"
            :data-testid="`verify-provider-btn-${asProvider(row).id}`"
            @click="handleVerify(asProvider(row))"
          >
            <span v-if="verifyingId === asProvider(row).id" class="spinner" aria-hidden="true" />
            <BaseIcon v-else name="check-circle" :size="13" />
            <span>Verify</span>
          </button>
          <button
            type="button"
            class="btn btn-ghost btn-xs"
            :data-testid="`edit-provider-btn-${asProvider(row).id}`"
            @click="emit('edit', asProvider(row))"
          >
            Edit
          </button>
          <button
            type="button"
            class="btn btn-danger btn-xs"
            :data-testid="`delete-provider-btn-${asProvider(row).id}`"
            @click="openDeleteModal(asProvider(row))"
          >
            <BaseIcon name="trash" :size="13" />
            <span>Delete</span>
          </button>
        </div>
        <span v-else class="text-xs text-[var(--text-muted)]">Read-only</span>
      </template>
    </OperationalTable>

    <Teleport to="body">
      <div v-if="deletingProvider" class="modal-backdrop" @click.self="closeDeleteModal">
        <section
          class="modal-dialog delete-modal"
          role="dialog"
          aria-modal="true"
          :aria-labelledby="deleteTitleId"
        >
          <header class="delete-head">
            <h2 :id="deleteTitleId" class="text-base font-semibold text-[var(--text-primary)]">
              Delete Git Provider
            </h2>
            <button
              type="button"
              class="btn btn-ghost btn-xs icon-btn"
              aria-label="Close delete dialog"
              :disabled="deleteSubmitting"
              @click="closeDeleteModal"
            >
              <BaseIcon name="x" :size="15" />
            </button>
          </header>

          <p class="text-xs text-[var(--text-secondary)]">
            Remove <strong>{{ deletingProvider.name }}</strong>? Existing deploy apps will remain intact
            but will lose webhook ingestion and repository browsing through this provider.
          </p>

          <div v-if="deleteError" class="alert-banner" role="alert">
            <BaseIcon name="alert-circle" :size="14" />
            <span>{{ deleteError }}</span>
          </div>

          <FourEyesApprovalBar
            v-if="!auth.canBypassFourEyes || deleteForceFourEyes"
            v-model="deleteApprovalId"
            :action-kind="ACTION_GIT_PROVIDER_DELETE"
            :target-id="deletingProvider.id"
            :target-label="deletingProvider.name"
            :payload="deleteApprovalPayload"
            :mandatory="deleteForceFourEyes"
            input-test-id="git-provider-delete-approval-input"
            queue-btn-test-id="git-provider-delete-approval-btn"
            :disabled="deleteSubmitting"
          />

          <footer class="delete-footer">
            <button
              type="button"
              class="btn btn-secondary"
              :disabled="deleteSubmitting"
              @click="closeDeleteModal"
            >
              Cancel
            </button>
            <button
              type="button"
              class="btn btn-danger"
              :disabled="deleteSubmitting || Boolean(deleteApprovalError)"
              data-testid="git-provider-delete-confirm-btn"
              @click="confirmDelete"
            >
              <span v-if="deleteSubmitting" class="spinner" aria-hidden="true" />
              <span>Delete Provider</span>
            </button>
          </footer>
        </section>
      </div>
    </Teleport>
  </section>
</template>

<style scoped>
.providers-tab {
  display: flex;
  flex-direction: column;
  gap: 12px;
  min-width: 0;
}

.secret-banner {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 14px 16px;
  border-radius: var(--rounded-lg);
  background-color: var(--bg-pill-amber);
  border: 1px solid var(--border-pill-amber);
  color: var(--text-primary);
}

.secret-banner-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.secret-banner-title {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: var(--text-body-sm);
  color: var(--fg-pill-amber);
}

.secret-banner-copy {
  font-size: var(--text-caption);
  color: var(--text-secondary);
}

.secret-row {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.secret-label {
  font-size: 11px;
  text-transform: uppercase;
  color: var(--text-muted);
  min-width: 76px;
}

.secret-code {
  flex: 1;
  min-width: 0;
  padding: 4px 8px;
  border-radius: var(--rounded-sm);
  background-color: var(--bg-field);
  border: 1px solid var(--color-border-subtle);
  font-size: 12px;
  overflow-wrap: anywhere;
}

.notice-banner {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 10px 12px;
  border-radius: var(--rounded-md);
  background-color: var(--bg-pill-emerald);
  border: 1px solid var(--border-pill-emerald);
  color: var(--fg-pill-emerald);
  font-size: var(--text-caption);
}

.provider-cell {
  display: flex;
  flex-direction: column;
  gap: 3px;
  min-width: 0;
  max-width: 320px;
}

.provider-title-row {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.webhook-url-cell {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  max-width: 280px;
}

.webhook-path {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: 11px;
  color: var(--text-secondary);
}

.row-actions {
  display: inline-flex;
  align-items: center;
  justify-content: flex-end;
  gap: 8px;
  flex-wrap: wrap;
}

.delete-modal {
  width: min(480px, 95vw);
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.delete-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.delete-footer {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
  padding-top: 8px;
  border-top: 1px solid var(--color-border-subtle);
}
</style>
