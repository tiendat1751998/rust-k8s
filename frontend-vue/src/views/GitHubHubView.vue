<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import {
  GIT_TRACEABILITY_SYNC_STATE,
  buildGitWebhookIngestUrl,
  listGitProviders,
  listGitTraceability,
  type GitCursorListResponse,
  type GitProviderDto,
  type GitTraceabilityRowDto,
  type VerifyGitProviderResponse,
} from '@/api/gitHub';
import { CAPABILITY } from '@/api/iam';
import { invalidateSwrKey, useSwrQuery } from '@/composables/useSwrQuery';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CompactSummaryStrip, {
  type SummaryStripItem,
} from '@/components/common/CompactSummaryStrip.vue';
import PageHeader from '@/components/common/PageHeader.vue';
import UnderlineTabs, { type TabOption } from '@/components/common/UnderlineTabs.vue';
import GitDeliveriesTab from '@/components/github/GitDeliveriesTab.vue';
import GitProviderModal from '@/components/github/GitProviderModal.vue';
import GitProvidersTab from '@/components/github/GitProvidersTab.vue';
import GitPullRequestsTab from '@/components/github/GitPullRequestsTab.vue';
import GitRepositoriesTab from '@/components/github/GitRepositoriesTab.vue';
import GitTraceabilityTab from '@/components/github/GitTraceabilityTab.vue';
import { computeRatioPct } from '@/utils/format';

const GITHUB_HUB_TAB = {
  PROVIDERS: 'providers',
  REPOSITORIES: 'repositories',
  PULLS: 'pulls',
  DELIVERIES: 'deliveries',
  TRACEABILITY: 'traceability',
} as const;
type GitHubHubTab = (typeof GITHUB_HUB_TAB)[keyof typeof GITHUB_HUB_TAB];

const route = useRoute();
const router = useRouter();
const auth = useAuthStore();

const canManageGitHub = computed(() => auth.can(CAPABILITY.GITHUB_MANAGE));
const canReadDeploy = computed(() => auth.can(CAPABILITY.DEPLOY_READ));

const providersQuery = useSwrQuery<GitCursorListResponse<GitProviderDto>>(
  () =>
    auth.isAuthenticated && auth.workspaceId.trim() && canManageGitHub.value
      ? 'github:providers'
      : null,
  async (signal) => {
    const res = await listGitProviders({ limit: 100 }, signal);
    return res.data;
  },
  { revalidateOnFocus: false },
);

const traceabilityQuery = useSwrQuery<GitCursorListResponse<GitTraceabilityRowDto>>(
  () =>
    auth.isAuthenticated && auth.workspaceId.trim() && canReadDeploy.value
      ? 'github:traceability'
      : null,
  async (signal) => {
    const res = await listGitTraceability({ limit: 50 }, signal);
    return res.data;
  },
  { revalidateOnFocus: false },
);

const providers = computed<GitProviderDto[]>(() => providersQuery.data.value?.items ?? []);
const traceabilityRows = computed<GitTraceabilityRowDto[]>(
  () => traceabilityQuery.data.value?.items ?? [],
);
const traceabilityNextCursor = computed<string | null>(
  () => traceabilityQuery.data.value?.next_cursor ?? null,
);

const visibleTabs = computed<TabOption[]>(() => {
  const list: TabOption[] = [];
  if (canManageGitHub.value) {
    list.push(
      { id: GITHUB_HUB_TAB.PROVIDERS, label: 'Providers', count: providers.value.length },
      { id: GITHUB_HUB_TAB.REPOSITORIES, label: 'Repositories' },
      { id: GITHUB_HUB_TAB.PULLS, label: 'Pull Requests' },
      { id: GITHUB_HUB_TAB.DELIVERIES, label: 'Webhook Deliveries' },
    );
  }
  if (canReadDeploy.value) {
    list.push({
      id: GITHUB_HUB_TAB.TRACEABILITY,
      label: 'Deploy Traceability',
      count: canManageGitHub.value ? traceabilityRows.value.length : undefined,
    });
  }
  return list;
});

const visibleTabIds = computed(() => visibleTabs.value.map((t) => t.id).join(','));

function isAllowedTab(tabId: unknown): tabId is GitHubHubTab {
  return typeof tabId === 'string' && visibleTabs.value.some((t) => t.id === tabId);
}

function defaultTab(): GitHubHubTab {
  return (visibleTabs.value[0]?.id as GitHubHubTab) ?? GITHUB_HUB_TAB.TRACEABILITY;
}

const activeTab = ref<GitHubHubTab>(
  isAllowedTab(route.query.tab) ? route.query.tab : defaultTab(),
);

function onSelectTab(nextTab: string): void {
  if (!isAllowedTab(nextTab)) return;
  activeTab.value = nextTab;
  if (route.query.tab !== nextTab) {
    void router.replace({ query: { ...route.query, tab: nextTab } });
  }
}

watch(
  () => route.query.tab,
  (rawTab) => {
    if (isAllowedTab(rawTab)) {
      activeTab.value = rawTab;
    } else if (typeof rawTab === 'string') {
      const fallback = defaultTab();
      activeTab.value = fallback;
      if (visibleTabs.value.length > 0 && rawTab !== fallback) {
        void router.replace({ query: { ...route.query, tab: fallback } });
      }
    }
  },
  { immediate: true },
);

watch(visibleTabIds, () => {
  if (!isAllowedTab(activeTab.value)) {
    const fallback = defaultTab();
    activeTab.value = fallback;
    if (visibleTabs.value.length > 0 && route.query.tab !== fallback) {
      void router.replace({ query: { ...route.query, tab: fallback } });
    }
  }
});

const modalOpen = ref(false);
const editingProvider = ref<GitProviderDto | null>(null);
const revealedSecret = ref<{ providerName: string; secret: string; ingestUrl: string } | null>(null);

watch(
  () => auth.workspaceId,
  () => {
    modalOpen.value = false;
    editingProvider.value = null;
    revealedSecret.value = null;
  },
);

const summaryItems = computed<SummaryStripItem[]>(() => {
  const items: SummaryStripItem[] = [];
  if (canManageGitHub.value) {
    const total = providers.value.length;
    const verified = providers.value.filter((p) => Boolean(p.last_verified_at) && !p.last_error).length;
    const errored = providers.value.filter((p) => Boolean(p.last_error)).length;
    items.push({
      key: 'providers',
      label: 'Git Providers',
      value: total,
      tone: errored > 0 ? 'warning' : verified > 0 ? 'success' : 'neutral',
      icon: 'git-branch',
      ...(total > 0 ? { subtitle: `${verified} verified${errored > 0 ? ` · ${errored} error` : ''}` } : {}),
      ratioTone: 'sky',
      ...(total > 0 ? { ratio: computeRatioPct(verified, total) } : {}),
    });
  }
  if (canReadDeploy.value) {
    const totalApps = traceabilityRows.value.length;
    const inSync = traceabilityRows.value.filter(
      (r) => r.sync_state === GIT_TRACEABILITY_SYNC_STATE.IN_SYNC,
    ).length;
    const behind = traceabilityRows.value.filter(
      (r) => r.sync_state === GIT_TRACEABILITY_SYNC_STATE.BEHIND,
    ).length;
    const failed = traceabilityRows.value.filter(
      (r) => r.sync_state === GIT_TRACEABILITY_SYNC_STATE.FAILED,
    ).length;
    items.push(
      {
        key: 'tracked-apps',
        label: 'Tracked Apps',
        value: totalApps,
        tone: 'neutral',
        icon: 'layers',
        ...(totalApps > 0 ? { subtitle: `${inSync} in sync` } : {}),
        ratioTone: 'emerald',
        ...(totalApps > 0 ? { ratio: computeRatioPct(inSync, totalApps) } : {}),
      },
      {
        key: 'behind-apps',
        label: 'Behind Commit',
        value: behind,
        tone: behind > 0 ? 'warning' : 'neutral',
        pill: behind > 0,
        icon: 'git-commit',
      },
      {
        key: 'failed-apps',
        label: 'Failed Deploys',
        value: failed,
        tone: failed > 0 ? 'danger' : 'neutral',
        pill: failed > 0,
        icon: 'alert-triangle',
      },
    );
  }
  return items;
});

function openCreateProvider(): void {
  if (!canManageGitHub.value) return;
  editingProvider.value = null;
  modalOpen.value = true;
}

function openEditProvider(provider: GitProviderDto): void {
  if (!canManageGitHub.value) return;
  editingProvider.value = provider;
  modalOpen.value = true;
}

function handleProviderSaved(saved: GitProviderDto): void {
  modalOpen.value = false;
  editingProvider.value = null;
  if (saved.webhook_secret) {
    const origin = typeof window !== 'undefined' ? window.location.origin : '';
    revealedSecret.value = {
      providerName: saved.name,
      secret: saved.webhook_secret,
      ingestUrl: buildGitWebhookIngestUrl(origin, saved.webhook_ingest_path),
    };
  }
  invalidateSwrKey('github:');
  void providersQuery.refresh();
  if (canReadDeploy.value) {
    void traceabilityQuery.refresh();
  }
}

function handleProviderDeleted(): void {
  revealedSecret.value = null;
  invalidateSwrKey('github:');
  void providersQuery.refresh();
  if (canReadDeploy.value) {
    void traceabilityQuery.refresh();
  }
}

function handleProviderVerified(result: VerifyGitProviderResponse): void {
  const existing = providersQuery.data.value;
  if (existing) {
    void providersQuery.mutate(
      {
        ...existing,
        items: existing.items.map((p) =>
          p.id === result.provider_id
            ? {
                ...p,
                account_login: result.account_login ?? p.account_login,
                last_verified_at: result.verified_at,
                last_error: result.reachable ? null : result.error,
              }
            : p,
        ),
      },
      { revalidate: false },
    );
  }
}

async function handleRefreshAll(): Promise<void> {
  const tasks: Promise<unknown>[] = [];
  if (canManageGitHub.value) {
    tasks.push(providersQuery.refresh());
  }
  if (canReadDeploy.value) {
    tasks.push(traceabilityQuery.refresh());
  }
  await Promise.all(tasks);
}

onUnmounted(() => {
  revealedSecret.value = null;
});
</script>

<template>
  <main class="view-container" data-testid="github-hub-view">
    <PageHeader
      title="GitHub & GitOps"
      description="Manage Git providers, browse repositories & pull requests, audit HMAC webhooks, and verify commit-to-deploy traceability."
    >
      <template #actions>
        <button
          type="button"
          class="btn btn-secondary btn-sm"
          :disabled="providersQuery.isValidating.value || traceabilityQuery.isValidating.value"
          data-testid="github-refresh-btn"
          @click="handleRefreshAll"
        >
          <BaseIcon name="refresh" :size="14" />
          <span>Refresh</span>
        </button>
        <button
          v-if="canManageGitHub"
          type="button"
          class="btn btn-primary btn-sm"
          data-testid="add-git-provider-btn"
          @click="openCreateProvider"
        >
          <BaseIcon name="plus" :size="14" />
          <span>Add Provider</span>
        </button>
      </template>
    </PageHeader>

    <CompactSummaryStrip v-if="summaryItems.length > 0" :items="summaryItems" />

    <UnderlineTabs
      :model-value="activeTab"
      :tabs="visibleTabs"
      :sync-url="false"
      @update:model-value="onSelectTab"
    />

    <GitProvidersTab
      v-if="activeTab === GITHUB_HUB_TAB.PROVIDERS && canManageGitHub"
      :providers="providers"
      :loading="providersQuery.isLoading.value"
      :error="providersQuery.error.value?.message ?? null"
      :can-manage="canManageGitHub"
      :revealed-secret="revealedSecret"
      @retry="providersQuery.refresh()"
      @create="openCreateProvider"
      @edit="openEditProvider"
      @deleted="handleProviderDeleted"
      @verified="handleProviderVerified"
      @dismiss-secret="revealedSecret = null"
    />

    <GitRepositoriesTab
      v-else-if="activeTab === GITHUB_HUB_TAB.REPOSITORIES && canManageGitHub"
      :providers="providers"
      :can-manage="canManageGitHub"
    />

    <GitPullRequestsTab
      v-else-if="activeTab === GITHUB_HUB_TAB.PULLS && canManageGitHub"
      :providers="providers"
    />

    <GitDeliveriesTab
      v-else-if="activeTab === GITHUB_HUB_TAB.DELIVERIES && canManageGitHub"
      :providers="providers"
    />

    <GitTraceabilityTab
      v-else-if="activeTab === GITHUB_HUB_TAB.TRACEABILITY && canReadDeploy"
      :rows="traceabilityRows"
      :next-cursor="traceabilityNextCursor"
      :loading="traceabilityQuery.isLoading.value"
      :error="traceabilityQuery.error.value?.message ?? null"
      @refresh="traceabilityQuery.refresh()"
    />

    <GitProviderModal
      v-if="canManageGitHub"
      :open="modalOpen"
      :provider="editingProvider"
      @close="modalOpen = false"
      @saved="handleProviderSaved"
    />
  </main>
</template>
