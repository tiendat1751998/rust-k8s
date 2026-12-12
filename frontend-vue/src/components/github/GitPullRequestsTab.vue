<script setup lang="ts">
import { computed, ref, useId, watch } from 'vue';
import {
  GIT_PR_STATE,
  gitPrStateBadgeClass,
  gitPrStateLabel,
  gitProviderKindLabel,
  listGitPullRequests,
  listGitRepos,
  safeExternalHttpUrl,
  validateRepoFullName,
  type GitPagedListResponse,
  type GitPrState,
  type GitProviderDto,
  type GitPullRequestDto,
  type GitRepoDto,
} from '@/api/gitHub';
import { useSwrQuery } from '@/composables/useSwrQuery';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import { formatRelativeTime } from '@/utils/format';

const props = defineProps<{
  providers: GitProviderDto[];
}>();

const auth = useAuthStore();
const uid = useId();
const providerSelectId = `git-pr-provider-${uid}`;
const repoSelectId = `git-pr-repo-${uid}`;
const customRepoId = `git-pr-custom-repo-${uid}`;

const PR_STATE_OPTIONS: readonly GitPrState[] = [
  GIT_PR_STATE.OPEN,
  GIT_PR_STATE.CLOSED,
  GIT_PR_STATE.MERGED,
  GIT_PR_STATE.ALL,
];

const selectedProviderId = ref<string>('');
const selectedRepo = ref<string>('');
const customRepoInput = ref<string>('');
const prState = ref<GitPrState>(GIT_PR_STATE.OPEN);
const page = ref(1);
const perPage = 30;

watch(
  () => props.providers,
  (list) => {
    if (list.length === 0) {
      selectedProviderId.value = '';
      selectedRepo.value = '';
      return;
    }
    if (!list.some((p) => p.id === selectedProviderId.value)) {
      selectedProviderId.value = list[0].id;
    }
  },
  { immediate: true },
);

watch(selectedProviderId, () => {
  selectedRepo.value = '';
  customRepoInput.value = '';
  page.value = 1;
});

watch(
  () => auth.workspaceId,
  () => {
    selectedRepo.value = '';
    customRepoInput.value = '';
    page.value = 1;
  },
);

const reposQuery = useSwrQuery<GitPagedListResponse<GitRepoDto>>(
  () =>
    auth.isAuthenticated && auth.workspaceId.trim() && selectedProviderId.value
      ? `github:pr-repos:${selectedProviderId.value}`
      : null,
  async (signal) => {
    const res = await listGitRepos(selectedProviderId.value, { page: 1, per_page: 50 }, signal);
    return res.data;
  },
  { revalidateOnFocus: false },
);

const repoOptions = computed<GitRepoDto[]>(() => reposQuery.data.value?.items ?? []);

watch(
  repoOptions,
  (list) => {
    if (list.length === 0) {
      if (!customRepoInput.value.trim()) selectedRepo.value = '';
      return;
    }
    if (!selectedRepo.value || !list.some((r) => r.full_name === selectedRepo.value)) {
      selectedRepo.value = list[0].full_name;
    }
  },
  { immediate: true },
);

const selectedProviderKind = computed(
  () => props.providers.find((p) => p.id === selectedProviderId.value)?.provider_kind ?? null,
);
const effectiveRepo = computed<string>(() => customRepoInput.value.trim() || selectedRepo.value.trim());
const customRepoError = computed<string | null>(() =>
  customRepoInput.value.trim()
    ? validateRepoFullName(customRepoInput.value, selectedProviderKind.value)
    : null,
);

watch([selectedProviderId, effectiveRepo, prState], () => {
  page.value = 1;
});

const pullsQuery = useSwrQuery<GitPagedListResponse<GitPullRequestDto>>(
  () =>
    auth.isAuthenticated &&
    auth.workspaceId.trim() &&
    selectedProviderId.value &&
    effectiveRepo.value &&
    !customRepoError.value
      ? `github:pulls:${selectedProviderId.value}:${effectiveRepo.value}:${prState.value}:${page.value}`
      : null,
  async (signal) => {
    const res = await listGitPullRequests(
      selectedProviderId.value,
      effectiveRepo.value,
      { state: prState.value, page: page.value, per_page: perPage },
      signal,
    );
    return res.data;
  },
  { revalidateOnFocus: false },
);

const pulls = computed<GitPullRequestDto[]>(() => pullsQuery.data.value?.items ?? []);
const hasMore = computed<boolean>(() => Boolean(pullsQuery.data.value?.has_more));
const asPr = (row: Record<string, unknown>): GitPullRequestDto => row as unknown as GitPullRequestDto;

const columns: TableColumn[] = [
  { key: 'title', label: 'Pull Request', sortable: true },
  { key: 'state', label: 'State' },
  { key: 'branches', label: 'Branch Flow', mono: true },
  { key: 'head_sha', label: 'Head SHA', mono: true },
  { key: 'updated_at', label: 'Updated', mono: true },
  { key: 'actions', label: 'Link', align: 'right' },
];
</script>

<template>
  <section class="pulls-tab" aria-label="Pull Requests">
    <EmptyState
      v-if="providers.length === 0"
      title="Connect a Git provider first"
      description="Add a GitHub, GitLab, or Gitea connection in the Providers tab to inspect pull requests."
      icon="git-pull-request"
    />

    <template v-else>
      <div class="pr-toolbar">
        <div class="pr-filters">
          <div class="pr-field">
            <label :for="providerSelectId" class="sr-only">Git Provider</label>
            <select
              :id="providerSelectId"
              v-model="selectedProviderId"
              class="select select-sm"
              data-testid="git-pulls-provider-select"
            >
              <option v-for="p in providers" :key="p.id" :value="p.id">
                {{ p.name }} ({{ gitProviderKindLabel(p.provider_kind) }})
              </option>
            </select>
          </div>

          <div class="pr-field">
            <label :for="repoSelectId" class="sr-only">Repository</label>
            <select
              :id="repoSelectId"
              v-model="selectedRepo"
              class="select select-sm font-mono"
              :disabled="repoOptions.length === 0"
              data-testid="git-pulls-repo-select"
            >
              <option v-if="repoOptions.length === 0" value="">No repos loaded</option>
              <option v-for="r in repoOptions" :key="r.full_name" :value="r.full_name">
                {{ r.full_name }}
              </option>
            </select>
          </div>

          <div class="pr-field">
            <label :for="customRepoId" class="sr-only">Custom repository owner/repo</label>
            <input
              :id="customRepoId"
              v-model="customRepoInput"
              type="text"
              class="input input-sm font-mono"
              placeholder="Or type owner/repo"
              :aria-invalid="Boolean(customRepoError)"
              data-testid="git-pulls-custom-repo-input"
            />
          </div>
        </div>

        <div class="pr-actions">
          <div class="segmented-control" role="group" aria-label="Pull Request State Filter">
            <button
              v-for="st in PR_STATE_OPTIONS"
              :key="st"
              type="button"
              class="segmented-btn"
              :class="{ 'is-active': prState === st }"
              :data-testid="`git-pulls-state-${st}`"
              @click="prState = st"
            >
              {{ gitPrStateLabel(st) }}
            </button>
          </div>

          <button
            type="button"
            class="btn btn-secondary btn-sm"
            :disabled="pullsQuery.isValidating.value || !effectiveRepo || Boolean(customRepoError)"
            @click="pullsQuery.refresh()"
          >
            <BaseIcon name="refresh" :size="14" />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      <div v-if="customRepoError" class="alert-banner" role="alert">
        <BaseIcon name="alert-circle" :size="14" />
        <span>{{ customRepoError }}</span>
      </div>

      <OperationalTable
        v-else
        :columns="columns"
        :rows="pulls as unknown as Record<string, unknown>[]"
        row-key="number"
        :loading="pullsQuery.isLoading.value || reposQuery.isLoading.value"
        :error="pullsQuery.error.value?.message ?? reposQuery.error.value?.message ?? null"
        empty-title="No pull requests found"
        empty-description="Select a repository or change the state filter to view pull requests."
        @retry="pullsQuery.refresh()"
      >
        <template #cell-title="{ row }">
          <div class="pr-title-cell">
            <div class="pr-title-line">
              <span class="font-mono text-xs text-[var(--text-muted)]">#{{ asPr(row).number }}</span>
              <span class="font-medium text-[var(--text-primary)]">{{ asPr(row).title }}</span>
              <span v-if="asPr(row).draft" class="badge badge-neutral">Draft</span>
            </div>
            <span v-if="asPr(row).author_login" class="font-mono text-[11px] text-[var(--text-muted)]">
              @{{ asPr(row).author_login }}
            </span>
          </div>
        </template>

        <template #cell-state="{ row }">
          <span class="badge" :class="gitPrStateBadgeClass(asPr(row).state)">
            {{ gitPrStateLabel(asPr(row).state) }}
          </span>
        </template>

        <template #cell-branches="{ row }">
          <div class="branch-flow font-mono">
            <span class="badge badge-neutral">{{ asPr(row).head_branch }}</span>
            <BaseIcon name="arrow-right" :size="12" class="text-[var(--text-muted)]" />
            <span class="badge badge-sky">{{ asPr(row).base_branch }}</span>
          </div>
        </template>

        <template #cell-head_sha="{ row }">
          <div v-if="asPr(row).head_sha" class="sha-cell">
            <code class="font-mono text-xs">{{ asPr(row).head_sha?.slice(0, 7) }}</code>
            <CopyButton
              :value="asPr(row).head_sha ?? ''"
              size="xs"
              aria-label="Copy pull request head commit SHA"
            />
          </div>
          <span v-else class="text-xs text-[var(--text-muted)]">--</span>
        </template>

        <template #cell-updated_at="{ row }">
          <span class="text-xs text-[var(--text-secondary)]">
            {{ formatRelativeTime(asPr(row).updated_at ?? asPr(row).created_at) }}
          </span>
        </template>

        <template #cell-actions="{ row }">
          <a
            v-if="safeExternalHttpUrl(asPr(row).html_url)"
            :href="safeExternalHttpUrl(asPr(row).html_url) ?? undefined"
            target="_blank"
            rel="noopener noreferrer"
            class="btn btn-ghost btn-xs"
          >
            <span>Open</span>
            <BaseIcon name="external-link" :size="12" />
          </a>
          <span v-else class="text-xs text-[var(--text-muted)]">--</span>
        </template>
      </OperationalTable>

      <div v-if="page > 1 || hasMore" class="pager-row">
        <button
          type="button"
          class="btn btn-secondary btn-sm"
          :disabled="page <= 1 || pullsQuery.isValidating.value"
          @click="page = Math.max(1, page - 1)"
        >
          Previous
        </button>
        <span class="font-mono text-xs text-[var(--text-muted)]">Page {{ page }}</span>
        <button
          type="button"
          class="btn btn-secondary btn-sm"
          :disabled="!hasMore || pullsQuery.isValidating.value"
          @click="page += 1"
        >
          Next
        </button>
      </div>
    </template>
  </section>
</template>

<style scoped>
.pulls-tab {
  display: flex;
  flex-direction: column;
  gap: 12px;
  min-width: 0;
}

.pr-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}

.pr-filters,
.pr-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.pr-field {
  min-width: 180px;
}

.pr-title-cell {
  display: flex;
  flex-direction: column;
  gap: 3px;
  max-width: 360px;
}

.pr-title-line {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.branch-flow,
.sha-cell {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.pager-row {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 10px;
}

@media (max-width: 767.98px) {
  .pr-filters,
  .pr-field {
    width: 100%;
    min-width: 0;
  }
}
</style>
