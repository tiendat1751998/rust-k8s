<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import {
  isFourEyesApprovalRequiredError,
  validateOptionalApprovalUuid,
} from '@/api/approvals';
import {
  ACTION_GIT_PROVIDER_MUTATE,
  AVAILABLE_GIT_WEBHOOK_EVENTS,
  DEFAULT_GIT_WEBHOOK_EVENTS,
  buildGitWebhookRegisterApprovalPayload,
  gitProviderKindLabel,
  listGitBranches,
  listGitCommits,
  listGitRepos,
  normalizeWebhookEvents,
  registerGitWebhook,
  safeExternalHttpUrl,
  validateRepoFullName,
  type GitBranchDto,
  type GitCommitDto,
  type GitPagedListResponse,
  type GitProviderDto,
  type GitRepoDto,
  type RegisterGitWebhookResponse,
} from '@/api/gitHub';
import { useSwrQuery } from '@/composables/useSwrQuery';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import { formatRelativeTime, isAbortError } from '@/utils/format';

const props = defineProps<{
  providers: GitProviderDto[];
  canManage: boolean;
}>();

const auth = useAuthStore();
const uid = useId();
const providerSelectId = `git-repos-provider-${uid}`;
const branchSelectId = `git-repos-branch-${uid}`;
const hookTitleId = `git-hook-title-${uid}`;
const hookActiveId = `git-hook-active-${uid}`;

const selectedProviderId = ref<string>('');
const searchQuery = ref('');
const page = ref(1);
const perPage = 30;

// Slide-over Branch & Commit inspector state
const inspectedRepo = ref<GitRepoDto | null>(null);
const branches = ref<GitBranchDto[]>([]);
const selectedBranch = ref<string>('');
const commits = ref<GitCommitDto[]>([]);
const inspectorLoading = ref(false);
const commitsLoading = ref(false);
const inspectorError = ref<string | null>(null);
let inspectorController: AbortController | null = null;
let commitsController: AbortController | null = null;
let inspectorEpoch = 0;

// Register Webhook modal state
const webhookRepo = ref<GitRepoDto | null>(null);
const webhookEvents = ref<string[]>([...DEFAULT_GIT_WEBHOOK_EVENTS]);
const webhookActive = ref(true);
const webhookApprovalId = ref('');
const webhookForceFourEyes = ref(false);
const webhookSubmitting = ref(false);
const webhookError = ref<string | null>(null);
const webhookResult = ref<RegisterGitWebhookResponse | null>(null);
let webhookController: AbortController | null = null;

watch(
  () => props.providers,
  (list) => {
    if (list.length === 0) {
      selectedProviderId.value = '';
      return;
    }
    if (!list.some((p) => p.id === selectedProviderId.value)) {
      selectedProviderId.value = list[0].id;
    }
  },
  { immediate: true },
);

watch([selectedProviderId, searchQuery], () => {
  page.value = 1;
});

watch(
  () => auth.workspaceId,
  () => {
    inspectorController?.abort();
    commitsController?.abort();
    webhookController?.abort();
    inspectedRepo.value = null;
    webhookRepo.value = null;
    webhookResult.value = null;
    branches.value = [];
    commits.value = [];
    page.value = 1;
    searchQuery.value = '';
  },
);

const reposQuery = useSwrQuery<GitPagedListResponse<GitRepoDto>>(
  () =>
    auth.isAuthenticated && auth.workspaceId.trim() && selectedProviderId.value
      ? `github:repos:${selectedProviderId.value}:${page.value}:${searchQuery.value.trim()}`
      : null,
  async (signal) => {
    const res = await listGitRepos(
      selectedProviderId.value,
      { page: page.value, per_page: perPage, search: searchQuery.value.trim() || undefined },
      signal,
    );
    return res.data;
  },
  { revalidateOnFocus: false },
);

const repos = computed<GitRepoDto[]>(() => reposQuery.data.value?.items ?? []);
const hasMoreRepos = computed<boolean>(() => Boolean(reposQuery.data.value?.has_more));
const asRepo = (row: Record<string, unknown>): GitRepoDto => row as unknown as GitRepoDto;

const columns: TableColumn[] = [
  { key: 'full_name', label: 'Repository', sortable: true },
  { key: 'default_branch', label: 'Default Branch', mono: true },
  { key: 'updated_at', label: 'Updated', mono: true },
  { key: 'actions', label: 'Actions', align: 'right' },
];

const selectedBranchObj = computed(() =>
  branches.value.find((b) => b.name === selectedBranch.value) ?? null,
);

const selectedProviderKind = computed(
  () => props.providers.find((p) => p.id === selectedProviderId.value)?.provider_kind ?? null,
);

const webhookRepoValidationError = computed(() =>
  webhookRepo.value
    ? validateRepoFullName(webhookRepo.value.full_name, selectedProviderKind.value)
    : null,
);
const webhookApprovalError = computed(() => validateOptionalApprovalUuid(webhookApprovalId.value));
const webhookTargetId = computed(() =>
  selectedProviderId.value && webhookRepo.value
    ? `${selectedProviderId.value}:${webhookRepo.value.full_name.trim()}`
    : '',
);
const webhookApprovalPayload = computed(() =>
  selectedProviderId.value && webhookRepo.value && !webhookRepoValidationError.value
    ? buildGitWebhookRegisterApprovalPayload({
        provider_id: selectedProviderId.value,
        repo_full_name: webhookRepo.value.full_name,
        events: webhookEvents.value,
        active: webhookActive.value,
      })
    : null,
);

async function loadCommitsForBranch(repoFullName: string, branchName: string): Promise<void> {
  if (!selectedProviderId.value) return;
  commitsController?.abort();
  const ctrl = new AbortController();
  commitsController = ctrl;
  commitsLoading.value = true;
  inspectorError.value = null;

  try {
    const res = await listGitCommits(
      selectedProviderId.value,
      repoFullName,
      { branch: branchName || undefined, page: 1, per_page: 25 },
      ctrl.signal,
    );
    if (ctrl.signal.aborted) return;
    commits.value = Array.isArray(res.data?.items) ? res.data.items : [];
  } catch (err) {
    if (isAbortError(err)) return;
    inspectorError.value = err instanceof Error ? err.message : 'Failed to load commits.';
  } finally {
    if (commitsController === ctrl) {
      commitsController = null;
    }
    commitsLoading.value = false;
  }
}

async function openRepoInspector(repo: GitRepoDto): Promise<void> {
  if (!selectedProviderId.value) return;
  inspectorEpoch += 1;
  const epoch = inspectorEpoch;
  inspectorController?.abort();
  commitsController?.abort();
  const ctrl = new AbortController();
  inspectorController = ctrl;

  inspectedRepo.value = repo;
  branches.value = [];
  commits.value = [];
  selectedBranch.value = repo.default_branch;
  inspectorLoading.value = true;
  inspectorError.value = null;

  try {
    const res = await listGitBranches(
      selectedProviderId.value,
      repo.full_name,
      { page: 1, per_page: 50 },
      ctrl.signal,
    );
    if (ctrl.signal.aborted || epoch !== inspectorEpoch) return;
    const list = Array.isArray(res.data?.items) ? res.data.items : [];
    branches.value = list;
    const resolvedBranch =
      list.find((b) => b.name === repo.default_branch)?.name ??
      list[0]?.name ??
      repo.default_branch;
    selectedBranch.value = resolvedBranch;
    await loadCommitsForBranch(repo.full_name, resolvedBranch);
  } catch (err) {
    if (isAbortError(err) || epoch !== inspectorEpoch) return;
    inspectorError.value =
      err instanceof Error ? err.message : 'Failed to load repository branches.';
  } finally {
    if (inspectorController === ctrl) {
      inspectorController = null;
    }
    if (epoch === inspectorEpoch) {
      inspectorLoading.value = false;
    }
  }
}

function closeInspector(): void {
  inspectorEpoch += 1;
  inspectorController?.abort();
  commitsController?.abort();
  inspectedRepo.value = null;
}

function onBranchChange(): void {
  if (!inspectedRepo.value) return;
  void loadCommitsForBranch(inspectedRepo.value.full_name, selectedBranch.value);
}

function openWebhookModal(repo: GitRepoDto): void {
  webhookRepo.value = repo;
  webhookEvents.value = [...DEFAULT_GIT_WEBHOOK_EVENTS];
  webhookActive.value = true;
  webhookApprovalId.value = '';
  webhookForceFourEyes.value = false;
  webhookError.value = null;
  webhookResult.value = null;
}

function closeWebhookModal(): void {
  if (webhookSubmitting.value) return;
  webhookController?.abort();
  webhookRepo.value = null;
  webhookResult.value = null;
  webhookError.value = null;
}

function toggleWebhookEvent(ev: string): void {
  const next = new Set(webhookEvents.value);
  if (next.has(ev)) {
    next.delete(ev);
  } else {
    next.add(ev);
  }
  webhookEvents.value = normalizeWebhookEvents(Array.from(next));
}

async function submitWebhookRegister(): Promise<void> {
  if (
    !webhookRepo.value ||
    !selectedProviderId.value ||
    webhookSubmitting.value ||
    webhookRepoValidationError.value ||
    webhookApprovalError.value
  ) {
    return;
  }
  webhookController?.abort();
  const ctrl = new AbortController();
  webhookController = ctrl;
  webhookSubmitting.value = true;
  webhookError.value = null;

  try {
    const res = await registerGitWebhook(
      selectedProviderId.value,
      {
        repo_full_name: webhookRepo.value.full_name,
        events: normalizeWebhookEvents(webhookEvents.value),
        active: webhookActive.value,
      },
      {
        approvalRequestId: webhookApprovalId.value.trim() || undefined,
        signal: ctrl.signal,
      },
    );
    if (ctrl.signal.aborted) return;
    webhookResult.value = res.data;
  } catch (err) {
    if (isAbortError(err)) return;
    if (isFourEyesApprovalRequiredError(err)) {
      webhookForceFourEyes.value = true;
    }
    webhookError.value =
      err instanceof Error ? err.message : 'Failed to register remote webhook.';
  } finally {
    if (webhookController === ctrl) {
      webhookController = null;
    }
    webhookSubmitting.value = false;
  }
}

function commitSubject(msg: string): string {
  return msg.split(/\r?\n/, 1)[0] || '(no commit message)';
}

function onWebhookKeydown(event: KeyboardEvent): void {
  if (!webhookRepo.value || event.key !== 'Escape') return;
  if (document.body.querySelector('.stepup-backdrop')) return;
  event.preventDefault();
  closeWebhookModal();
}

watch(webhookRepo, (current) => {
  if (current) {
    window.addEventListener('keydown', onWebhookKeydown);
  } else {
    window.removeEventListener('keydown', onWebhookKeydown);
  }
});

onUnmounted(() => {
  window.removeEventListener('keydown', onWebhookKeydown);
  inspectorController?.abort();
  commitsController?.abort();
  webhookController?.abort();
});
</script>

<template>
  <section class="repos-tab" aria-label="Git Repositories">
    <EmptyState
      v-if="providers.length === 0"
      title="Connect a Git provider first"
      description="Add a GitHub, GitLab, or Gitea connection in the Providers tab to browse repositories and register webhooks."
      icon="git-branch"
    />

    <template v-else>
      <FilterToolbar
        :search="searchQuery"
        :debounce-ms="250"
        search-placeholder="Search repositories..."
        search-test-id="git-repos-search-input"
        @update:search="searchQuery = $event"
      >
        <template #filters>
          <div class="inline-select">
            <label :for="providerSelectId" class="sr-only">Git Provider</label>
            <select
              :id="providerSelectId"
              v-model="selectedProviderId"
              class="select select-sm"
              data-testid="git-repos-provider-select"
            >
              <option v-for="p in providers" :key="p.id" :value="p.id">
                {{ p.name }} ({{ gitProviderKindLabel(p.provider_kind) }})
              </option>
            </select>
          </div>
        </template>

        <template #actions>
          <button
            type="button"
            class="btn btn-secondary btn-sm"
            :disabled="reposQuery.isValidating.value"
            @click="reposQuery.refresh()"
          >
            <BaseIcon name="refresh" :size="14" />
            <span>Refresh</span>
          </button>
        </template>
      </FilterToolbar>

      <OperationalTable
        :columns="columns"
        :rows="repos as unknown as Record<string, unknown>[]"
        :loading="reposQuery.isLoading.value"
        :error="reposQuery.error.value?.message ?? null"
        empty-title="No repositories matched"
        empty-description="Adjust the search query or verify the provider token has repository read scope."
        @retry="reposQuery.refresh()"
      >
        <template #cell-full_name="{ row }">
          <div class="repo-cell">
            <div class="repo-title-row">
              <button
                type="button"
                class="repo-name-btn font-mono"
                @click="openRepoInspector(asRepo(row))"
              >
                {{ asRepo(row).full_name }}
              </button>
              <span class="badge" :class="asRepo(row).private ? 'badge-amber' : 'badge-neutral'">
                {{ asRepo(row).private ? 'Private' : 'Public' }}
              </span>
            </div>
            <span v-if="asRepo(row).description" class="text-[11px] text-[var(--text-muted)] truncate">
              {{ asRepo(row).description }}
            </span>
          </div>
        </template>

        <template #cell-default_branch="{ row }">
          <span class="badge badge-sky font-mono">{{ asRepo(row).default_branch }}</span>
        </template>

        <template #cell-updated_at="{ row }">
          <span class="text-xs text-[var(--text-secondary)]">
            {{ formatRelativeTime(asRepo(row).updated_at) }}
          </span>
        </template>

        <template #cell-actions="{ row }">
          <div class="row-actions">
            <button
              type="button"
              class="btn btn-secondary btn-xs"
              data-testid="inspect-repo-btn"
              @click="openRepoInspector(asRepo(row))"
            >
              <BaseIcon name="git-commit" :size="13" />
              <span>Branches & Commits</span>
            </button>
            <button
              v-if="canManage"
              type="button"
              class="btn btn-primary btn-xs"
              data-testid="register-webhook-btn"
              @click="openWebhookModal(asRepo(row))"
            >
              <BaseIcon name="webhook" :size="13" />
              <span>Register Webhook</span>
            </button>
            <a
              v-if="safeExternalHttpUrl(asRepo(row).html_url)"
              :href="safeExternalHttpUrl(asRepo(row).html_url) ?? undefined"
              target="_blank"
              rel="noopener noreferrer"
              class="btn btn-ghost btn-xs icon-btn"
              aria-label="Open repository on Git provider"
            >
              <BaseIcon name="external-link" :size="13" />
            </a>
          </div>
        </template>
      </OperationalTable>

      <div v-if="page > 1 || hasMoreRepos" class="pager-row">
        <button
          type="button"
          class="btn btn-secondary btn-sm"
          :disabled="page <= 1 || reposQuery.isValidating.value"
          @click="page = Math.max(1, page - 1)"
        >
          Previous
        </button>
        <span class="font-mono text-xs text-[var(--text-muted)]">Page {{ page }}</span>
        <button
          type="button"
          class="btn btn-secondary btn-sm"
          :disabled="!hasMoreRepos || reposQuery.isValidating.value"
          @click="page += 1"
        >
          Next
        </button>
      </div>
    </template>

    <SlideOverDrawer
      :open="Boolean(inspectedRepo)"
      :title="inspectedRepo?.full_name ?? 'Repository Inspector'"
      subtitle="Branches & recent commits"
      width="min(620px, 100vw)"
      @close="closeInspector"
    >
      <div v-if="inspectorError" class="alert-banner mb-3" role="alert">
        <BaseIcon name="alert-circle" :size="14" />
        <span>{{ inspectorError }}</span>
      </div>

      <div v-if="inspectorLoading" class="flex items-center gap-2 py-6 text-xs text-[var(--text-muted)]">
        <span class="spinner" aria-hidden="true" />
        <span>Loading branches & commits...</span>
      </div>

      <template v-else-if="inspectedRepo">
        <div class="inspector-branch-bar">
          <div class="field-group flex-1 min-w-[180px]">
            <label :for="branchSelectId" class="field-label">Branch</label>
            <select
              :id="branchSelectId"
              v-model="selectedBranch"
              class="select select-sm font-mono"
              data-testid="inspector-branch-select"
              @change="onBranchChange"
            >
              <option v-for="b in branches" :key="b.name" :value="b.name">
                {{ b.name }}{{ b.protected ? ' (protected)' : '' }}
              </option>
            </select>
          </div>
          <div v-if="selectedBranchObj" class="branch-head-chip">
            <span class="font-mono text-xs text-[var(--text-muted)]">HEAD</span>
            <code class="font-mono text-xs text-[var(--text-primary)]">
              {{ selectedBranchObj.commit_sha.slice(0, 7) }}
            </code>
            <CopyButton
              :value="selectedBranchObj.commit_sha"
              size="xs"
              aria-label="Copy branch head commit SHA"
            />
          </div>
        </div>

        <div v-if="commitsLoading" class="flex items-center gap-2 py-4 text-xs text-[var(--text-muted)]">
          <span class="spinner" aria-hidden="true" />
          <span>Loading commits...</span>
        </div>

        <EmptyState
          v-else-if="commits.length === 0"
          compact
          title="No commits found"
          description="This branch has no visible commits."
          icon="git-commit"
        />

        <ul v-else class="commit-list">
          <li v-for="c in commits" :key="c.sha" class="commit-item">
            <div class="commit-head">
              <div class="commit-sha-group">
                <code class="badge badge-sky font-mono">{{ c.short_sha || c.sha.slice(0, 7) }}</code>
                <CopyButton :value="c.sha" size="xs" aria-label="Copy full commit SHA" />
              </div>
              <div class="commit-meta">
                <span class="text-xs text-[var(--text-secondary)]">
                  {{ c.author_login ? `@${c.author_login}` : c.author_name || 'unknown' }}
                </span>
                <span class="font-mono text-[11px] text-[var(--text-muted)]">
                  {{ formatRelativeTime(c.committed_at) }}
                </span>
                <a
                  v-if="safeExternalHttpUrl(c.html_url)"
                  :href="safeExternalHttpUrl(c.html_url) ?? undefined"
                  target="_blank"
                  rel="noopener noreferrer"
                  class="btn btn-ghost btn-xs icon-btn"
                  aria-label="Open commit on Git provider"
                >
                  <BaseIcon name="external-link" :size="12" />
                </a>
              </div>
            </div>
            <p class="commit-msg">{{ commitSubject(c.message) }}</p>
          </li>
        </ul>
      </template>
    </SlideOverDrawer>

    <Teleport to="body">
      <div v-if="webhookRepo" class="modal-backdrop" @click.self="closeWebhookModal">
        <section
          class="modal-dialog webhook-modal"
          role="dialog"
          aria-modal="true"
          :aria-labelledby="hookTitleId"
        >
          <header class="modal-head">
            <div class="min-w-0">
              <h2 :id="hookTitleId" class="text-base font-semibold text-[var(--text-primary)]">
                Register Repository Webhook
              </h2>
              <p class="font-mono text-xs text-[var(--text-muted)] truncate">
                {{ webhookRepo.full_name }}
              </p>
            </div>
            <button
              type="button"
              class="btn btn-ghost btn-xs icon-btn"
              aria-label="Close webhook modal"
              data-testid="close-register-webhook-btn"
              :disabled="webhookSubmitting"
              @click="closeWebhookModal"
            >
              <BaseIcon name="x" :size="15" />
            </button>
          </header>

          <div v-if="webhookError" class="alert-banner" role="alert">
            <BaseIcon name="alert-circle" :size="14" />
            <span>{{ webhookError }}</span>
          </div>

          <div v-if="webhookResult" class="webhook-success" role="status">
            <div class="flex items-center gap-2 font-medium text-[var(--fg-pill-emerald)]">
              <BaseIcon name="check-circle" :size="15" />
              <span>
                {{
                  webhookResult.already_existed
                    ? 'Webhook already registered on provider'
                    : 'Webhook registered on provider'
                }}
              </span>
            </div>
            <div class="font-mono text-xs text-[var(--text-secondary)]">
              Hook ID: <strong>{{ webhookResult.remote_hook_id }}</strong>
            </div>
            <div class="flex items-center gap-2 flex-wrap">
              <code class="text-xs font-mono text-[var(--text-primary)] break-all">
                {{ webhookResult.callback_url }}
              </code>
              <CopyButton :value="webhookResult.callback_url" size="xs" label="Copy Callback" />
            </div>
          </div>

          <form
            v-else
            class="webhook-form"
            data-testid="register-webhook-form"
            @submit.prevent="submitWebhookRegister"
          >
            <div class="field-group">
              <span class="field-label">Subscribed Events</span>
              <div class="event-chips">
                <label v-for="ev in AVAILABLE_GIT_WEBHOOK_EVENTS" :key="ev" class="event-check">
                  <input
                    type="checkbox"
                    :checked="webhookEvents.includes(ev)"
                    :disabled="webhookSubmitting"
                    @change="toggleWebhookEvent(ev)"
                  />
                  <span class="font-mono text-xs">{{ ev }}</span>
                </label>
              </div>
            </div>

            <div class="switch-card">
              <div class="min-w-0">
                <label :for="hookActiveId" class="field-label block cursor-pointer">
                  Active immediately
                </label>
                <span class="text-[11px] text-[var(--text-muted)]">
                  Deliver push & PR events to the control plane ingest endpoint.
                </span>
              </div>
              <input
                :id="hookActiveId"
                v-model="webhookActive"
                type="checkbox"
                class="ui-switch"
                :disabled="webhookSubmitting"
              />
            </div>

            <FourEyesApprovalBar
              v-if="!auth.canBypassFourEyes || webhookForceFourEyes"
              v-model="webhookApprovalId"
              :action-kind="ACTION_GIT_PROVIDER_MUTATE"
              :target-id="webhookTargetId"
              :target-label="webhookRepo.full_name"
              :payload="webhookApprovalPayload"
              :mandatory="webhookForceFourEyes"
              input-test-id="register-webhook-approval-input"
              queue-btn-test-id="register-webhook-approval-btn"
              :disabled="webhookSubmitting"
            />

            <footer class="modal-footer">
              <button
                type="button"
                class="btn btn-secondary"
                :disabled="webhookSubmitting"
                @click="closeWebhookModal"
              >
                Cancel
              </button>
              <button
                type="submit"
                class="btn btn-primary"
                :disabled="
                  webhookSubmitting ||
                  Boolean(webhookRepoValidationError) ||
                  Boolean(webhookApprovalError)
                "
                data-testid="register-webhook-submit-btn"
              >
                <span v-if="webhookSubmitting" class="spinner" aria-hidden="true" />
                <span>Register Webhook</span>
              </button>
            </footer>
          </form>
        </section>
      </div>
    </Teleport>
  </section>
</template>

<style scoped>
.repos-tab {
  display: flex;
  flex-direction: column;
  gap: 12px;
  min-width: 0;
}

.inline-select {
  min-width: 210px;
}

.repo-cell {
  display: flex;
  flex-direction: column;
  gap: 3px;
  min-width: 0;
  max-width: 380px;
}

.repo-title-row {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.repo-name-btn {
  border: 0;
  padding: 0;
  background: transparent;
  color: var(--color-primary);
  font-size: var(--text-caption);
  font-weight: 600;
  cursor: pointer;
  text-align: left;
}

.repo-name-btn:hover {
  text-decoration: underline;
}

.row-actions {
  display: inline-flex;
  align-items: center;
  justify-content: flex-end;
  gap: 8px;
  flex-wrap: wrap;
}

.pager-row {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 10px;
}

.inspector-branch-bar {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  margin-bottom: 14px;
  padding-bottom: 12px;
  border-bottom: 1px solid var(--color-border-subtle);
}

.branch-head-chip {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 8px;
  border-radius: var(--rounded-md);
  background-color: var(--surface-1);
  border: 1px solid var(--color-border-subtle);
}

.commit-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.commit-item {
  padding: 10px 12px;
  border-radius: var(--rounded-md);
  background-color: var(--surface-1);
  border: 1px solid var(--color-border-subtle);
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.commit-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.commit-sha-group,
.commit-meta {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.commit-msg {
  font-size: var(--text-caption);
  color: var(--text-primary);
  overflow-wrap: anywhere;
}

.webhook-modal {
  width: min(520px, 95vw);
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.modal-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
}

.webhook-form {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.event-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.event-check {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 6px 10px;
  border-radius: var(--rounded-md);
  background-color: var(--surface-1);
  border: 1px solid var(--color-border-subtle);
  cursor: pointer;
}

.webhook-success {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 12px;
  border-radius: var(--rounded-md);
  background-color: var(--bg-pill-emerald);
  border: 1px solid var(--border-pill-emerald);
}

.modal-footer {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
  padding-top: 8px;
  border-top: 1px solid var(--color-border-subtle);
}
</style>
