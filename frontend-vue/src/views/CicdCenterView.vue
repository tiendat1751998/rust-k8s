<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import {
  DEFAULT_REGISTRY_V2_LIMIT,
  REGISTRY_V2_SOURCE_KIND,
  getRegistryCatalog,
  getRegistryManifest,
  getRegistryTags,
  listRegistrySources,
  type DockerRegistryV2CatalogResult,
  type DockerRegistryV2ManifestResult,
  type DockerRegistryV2TagsResult,
  type RegistrySourcesResponse,
  type RegistryTargetFields,
} from '@/api/cicd';
import { listDeployApps, type DeployAppDto } from '@/api/deployApps';
import {
  gitSyncStateBadgeClass,
  gitSyncStateLabel,
  listGitTraceability,
  type GitTraceabilityRowDto,
} from '@/api/gitHub';
import { listAllWorkspaceHosts, type HostSummaryDto } from '@/api/hosts';
import { CAPABILITY } from '@/api/iam';
import GitDeployAppsPanel from '@/components/automation/GitDeployAppsPanel.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import KpiTelemetryRibbon, { type KpiRibbonItem } from '@/components/common/KpiTelemetryRibbon.vue';
import PageHeader from '@/components/common/PageHeader.vue';
import UnderlineTabs, { type TabOption } from '@/components/common/UnderlineTabs.vue';
import { useAuthStore } from '@/stores/authStore';
import {
  capitalizeLabel,
  formatBytes,
  formatRelativeTime,
  isAbortError,
  truncateDigest,
} from '@/utils/format';

const CICD_TAB = {
  PIPELINES: 'pipelines',
  REGISTRIES: 'registries',
  TRACEABILITY: 'traceability',
} as const;
const SETTLED_STATUS = { FULFILLED: 'fulfilled' } as const;
type CicdTab = (typeof CICD_TAB)[keyof typeof CICD_TAB];

interface UnifiedRegistryOption {
  key: string;
  label: string;
  sourceKind: (typeof REGISTRY_V2_SOURCE_KIND)[keyof typeof REGISTRY_V2_SOURCE_KIND];
  registryId?: string;
  nodeId?: string;
  endpointUrl?: string | null;
  hasLocal5000?: boolean;
}

const route = useRoute();
const router = useRouter();
const auth = useAuthStore();
const uid = useId();
const sourceSelectId = `reg-src-${uid}`;
const endpointInputId = `reg-ep-${uid}`;
const allowLanId = `reg-lan-${uid}`;
const repoFilterId = `reg-repo-flt-${uid}`;
const tagFilterId = `reg-tag-flt-${uid}`;

const canReadDeploy = computed(() => auth.can(CAPABILITY.DEPLOY_READ));
const canReadDocker = computed(() => auth.can(CAPABILITY.DOCKER_READ));
const canReadHosts = computed(() => auth.can(CAPABILITY.HOSTS_READ));
const canReadRegistrySources = computed(() => canReadDocker.value || canReadDeploy.value);
const canInspectRegistryV2 = computed(() => canReadDocker.value);

const hosts = ref<HostSummaryDto[]>([]);
const deployApps = ref<DeployAppDto[]>([]);
const registrySources = ref<RegistrySourcesResponse | null>(null);
const traceabilityRows = ref<GitTraceabilityRowDto[]>([]);
const loading = ref(false);
const errorMessage = ref<string | null>(null);
const loadWarnings = ref<string[]>([]);

// Registry v2 Explorer 3-pane state
const selectedSourceKey = ref('');
const customEndpointUrl = ref('');
const allowPrivateLan = ref(false);
const repoFilter = ref('');
const tagFilter = ref('');
const catalog = ref<DockerRegistryV2CatalogResult | null>(null);
const selectedRepo = ref('');
const tagsResult = ref<DockerRegistryV2TagsResult | null>(null);
const selectedTag = ref('');
const manifest = ref<DockerRegistryV2ManifestResult | null>(null);

const loadingCatalog = ref(false);
const loadingTags = ref(false);
const loadingManifest = ref(false);
const registryError = ref<string | null>(null);

let loadCtrl: AbortController | null = null;
let catalogCtrl: AbortController | null = null;
let tagsCtrl: AbortController | null = null;
let manifestCtrl: AbortController | null = null;
let loadEpoch = 0;
let catalogSeq = 0;
let tagsSeq = 0;
let manifestSeq = 0;

const registryOptions = computed<UnifiedRegistryOption[]>(() => {
  const opts: UnifiedRegistryOption[] = [];
  for (const reg of registrySources.value?.workspace_registries ?? []) {
    opts.push({
      key: `ws:${reg.id}`,
      label: `${reg.name} (${reg.registry_url})`,
      sourceKind: REGISTRY_V2_SOURCE_KIND.WORKSPACE_REGISTRY,
      registryId: reg.id,
      endpointUrl: reg.registry_url,
    });
  }
  const nodeSources = [...(registrySources.value?.node_local_sources ?? [])].sort(
    (a, b) => Number(b.local_registry_5000) - Number(a.local_registry_5000) || a.hostname.localeCompare(b.hostname),
  );
  for (const node of nodeSources) {
    opts.push({
      key: `node:${node.node_id}`,
      label: node.local_registry_5000
        ? `Node-Local: ${node.hostname} (${node.default_endpoint_url ?? 'port 5000'})`
        : `Node-Local: ${node.hostname} (custom endpoint)`,
      sourceKind: REGISTRY_V2_SOURCE_KIND.NODE_LOCAL,
      nodeId: node.node_id,
      endpointUrl: node.default_endpoint_url ?? null,
      hasLocal5000: node.local_registry_5000,
    });
  }
  return opts;
});

const selectedSource = computed<UnifiedRegistryOption | null>(
  () => registryOptions.value.find((o) => o.key === selectedSourceKey.value) ?? null,
);

const isNodeLocalSelected = computed(
  () => selectedSource.value?.sourceKind === REGISTRY_V2_SOURCE_KIND.NODE_LOCAL,
);

const filteredRepositories = computed<string[]>(() => {
  const q = repoFilter.value.trim().toLowerCase();
  const list = catalog.value?.repositories ?? [];
  return q ? list.filter((r) => r.toLowerCase().includes(q)) : list;
});

const filteredTags = computed<string[]>(() => {
  const q = tagFilter.value.trim().toLowerCase();
  const list = tagsResult.value?.tags ?? [];
  return q ? list.filter((t) => t.toLowerCase().includes(q)) : list;
});

const fullImageRef = computed<string>(() => {
  if (!manifest.value) return '';
  const ep = (customEndpointUrl.value.trim() || selectedSource.value?.endpointUrl || '').replace(
    /^https?:\/\//i,
    '',
  ).replace(/\/+$/, '');
  const prefix = ep ? `${ep}/` : '';
  return `${prefix}${manifest.value.repository}:${manifest.value.reference}`;
});

const nodeLocalCount = computed(
  () => (registrySources.value?.node_local_sources ?? []).filter((n) => n.local_registry_5000).length,
);

const totalRegistrySourcesCount = computed(
  () =>
    (registrySources.value?.workspace_registries.length ?? 0) +
    (registrySources.value?.node_local_sources.length ?? 0),
);

const recentReleasesCount = computed(() =>
  traceabilityRows.value.reduce((acc, row) => acc + row.recent_releases.length, 0),
);

const visibleTabs = computed<TabOption[]>(() => {
  const list: TabOption[] = [];
  if (canReadDeploy.value) {
    list.push({
      id: CICD_TAB.PIPELINES,
      label: 'Blue-Green Release Pipelines',
      count: deployApps.value.length,
    });
  }
  if (canReadRegistrySources.value) {
    list.push({
      id: CICD_TAB.REGISTRIES,
      label: 'Container Registry v2 Explorer',
      count: totalRegistrySourcesCount.value,
    });
  }
  if (canReadDeploy.value) {
    list.push({
      id: CICD_TAB.TRACEABILITY,
      label: 'Release Traceability',
      count: traceabilityRows.value.length,
    });
  }
  return list;
});

const visibleTabKey = computed(() => visibleTabs.value.map((t) => t.id).join(','));

function isAllowedTab(raw: unknown): raw is CicdTab {
  return typeof raw === 'string' && visibleTabs.value.some((t) => t.id === raw);
}

function defaultTab(): CicdTab {
  return (visibleTabs.value[0]?.id as CicdTab) ?? CICD_TAB.PIPELINES;
}

const activeTab = ref<CicdTab>(
  isAllowedTab(route.query.tab) ? route.query.tab : defaultTab(),
);

function selectTab(next: string): void {
  if (!isAllowedTab(next)) return;
  activeTab.value = next;
  if (route.query.tab !== next) {
    void router.replace({ query: { ...route.query, tab: next } });
  }
}

const kpiItems = computed<KpiRibbonItem[]>(() => [
  {
    key: 'deploy-apps',
    label: 'Deploy Apps',
    value: deployApps.value.length,
    tone: 'neutral',
    icon: 'zap',
  },
  {
    key: 'reg-sources',
    label: 'Registry Sources',
    value: totalRegistrySourcesCount.value,
    tone: 'neutral',
    icon: 'layers',
  },
  {
    key: 'node-local-regs',
    label: 'Node-Local Registries',
    value: nodeLocalCount.value,
    tone: nodeLocalCount.value > 0 ? 'success' : 'neutral',
    icon: 'server',
  },
  {
    key: 'recent-releases',
    label: 'Recent Releases',
    value: recentReleasesCount.value,
    tone: 'neutral',
    icon: 'git-commit',
  },
]);

function buildCurrentTarget(): RegistryTargetFields | null {
  const src = selectedSource.value;
  if (!src) return null;
  if (src.sourceKind === REGISTRY_V2_SOURCE_KIND.WORKSPACE_REGISTRY) {
    return {
      source_kind: REGISTRY_V2_SOURCE_KIND.WORKSPACE_REGISTRY,
      registry_id: src.registryId,
    };
  }
  const ep = customEndpointUrl.value.trim();
  return {
    source_kind: REGISTRY_V2_SOURCE_KIND.NODE_LOCAL,
    node_id: src.nodeId,
    ...(ep && ep !== src.endpointUrl ? { endpoint_url: ep } : {}),
    allow_private_lan: allowPrivateLan.value,
  };
}

function abortRegistryRequests(): void {
  catalogSeq += 1;
  tagsSeq += 1;
  manifestSeq += 1;
  catalogCtrl?.abort();
  catalogCtrl = null;
  tagsCtrl?.abort();
  tagsCtrl = null;
  manifestCtrl?.abort();
  manifestCtrl = null;
  loadingCatalog.value = false;
  loadingTags.value = false;
  loadingManifest.value = false;
}

function clearExplorerDrilldown(): void {
  abortRegistryRequests();
  catalog.value = null;
  selectedRepo.value = '';
  tagsResult.value = null;
  selectedTag.value = '';
  manifest.value = null;
  registryError.value = null;
}

async function handleLoadCatalog(): Promise<void> {
  if (!canInspectRegistryV2.value) return;
  const target = buildCurrentTarget();
  if (!target) return;
  clearExplorerDrilldown();
  catalogSeq += 1;
  const myCatalogSeq = catalogSeq;
  const ctrl = new AbortController();
  catalogCtrl = ctrl;
  loadingCatalog.value = true;
  try {
    const res = await getRegistryCatalog({ ...target, limit: DEFAULT_REGISTRY_V2_LIMIT }, ctrl.signal);
    if (myCatalogSeq !== catalogSeq || ctrl.signal.aborted) return;
    catalog.value = res.data;
  } catch (err) {
    if (isAbortError(err) || myCatalogSeq !== catalogSeq) return;
    registryError.value = err instanceof Error ? err.message : 'Failed to inspect registry catalog.';
  } finally {
    if (catalogCtrl === ctrl) catalogCtrl = null;
    if (myCatalogSeq === catalogSeq) loadingCatalog.value = false;
  }
}

async function handleSelectRepo(repo: string): Promise<void> {
  if (!canInspectRegistryV2.value) return;
  const target = buildCurrentTarget();
  if (!target) return;
  tagsSeq += 1;
  const myTagsSeq = tagsSeq;
  manifestSeq += 1;
  tagsCtrl?.abort();
  manifestCtrl?.abort();
  manifestCtrl = null;
  loadingManifest.value = false;
  selectedRepo.value = repo;
  selectedTag.value = '';
  tagsResult.value = null;
  manifest.value = null;
  registryError.value = null;

  const ctrl = new AbortController();
  tagsCtrl = ctrl;
  loadingTags.value = true;
  try {
    const res = await getRegistryTags(
      { ...target, repository: repo, limit: DEFAULT_REGISTRY_V2_LIMIT },
      ctrl.signal,
    );
    if (myTagsSeq !== tagsSeq || ctrl.signal.aborted) return;
    tagsResult.value = res.data;
  } catch (err) {
    if (isAbortError(err) || myTagsSeq !== tagsSeq) return;
    registryError.value = err instanceof Error ? err.message : `Failed to list tags for ${repo}.`;
  } finally {
    if (tagsCtrl === ctrl) tagsCtrl = null;
    if (myTagsSeq === tagsSeq) loadingTags.value = false;
  }
}

async function handleSelectTag(tag: string): Promise<void> {
  if (!canInspectRegistryV2.value || !selectedRepo.value) return;
  const target = buildCurrentTarget();
  if (!target) return;
  manifestSeq += 1;
  const myManifestSeq = manifestSeq;
  manifestCtrl?.abort();
  selectedTag.value = tag;
  manifest.value = null;
  registryError.value = null;

  const ctrl = new AbortController();
  manifestCtrl = ctrl;
  loadingManifest.value = true;
  try {
    const res = await getRegistryManifest(
      { ...target, repository: selectedRepo.value, reference: tag },
      ctrl.signal,
    );
    if (myManifestSeq !== manifestSeq || ctrl.signal.aborted) return;
    manifest.value = res.data;
  } catch (err) {
    if (isAbortError(err) || myManifestSeq !== manifestSeq) return;
    registryError.value =
      err instanceof Error ? err.message : `Failed to inspect manifest ${selectedRepo.value}:${tag}.`;
  } finally {
    if (manifestCtrl === ctrl) manifestCtrl = null;
    if (myManifestSeq === manifestSeq) loadingManifest.value = false;
  }
}

async function loadAll(): Promise<void> {
  loadEpoch += 1;
  const myEpoch = loadEpoch;
  loadCtrl?.abort();
  loadCtrl = null;

  if (!auth.isAuthenticated || !auth.workspaceId.trim()) {
    hosts.value = [];
    deployApps.value = [];
    registrySources.value = null;
    traceabilityRows.value = [];
    loading.value = false;
    return;
  }

  const ctrl = new AbortController();
  loadCtrl = ctrl;
  loading.value = true;
  errorMessage.value = null;
  loadWarnings.value = [];

  try {
    const [hostsSettled, appsSettled, regSettled, traceSettled] = await Promise.allSettled([
      canReadHosts.value ? listAllWorkspaceHosts(ctrl.signal) : Promise.resolve(null),
      canReadDeploy.value ? listDeployApps({ limit: 100 }, ctrl.signal) : Promise.resolve(null),
      canReadRegistrySources.value ? listRegistrySources(ctrl.signal) : Promise.resolve(null),
      canReadDeploy.value ? listGitTraceability({ limit: 50 }, ctrl.signal) : Promise.resolve(null),
    ]);
    if (myEpoch !== loadEpoch || ctrl.signal.aborted) return;

    const partialWarnings: string[] = [];
    if (hostsSettled.status === SETTLED_STATUS.FULFILLED) {
      if (hostsSettled.value?.data) hosts.value = hostsSettled.value.data;
    } else if (!isAbortError(hostsSettled.reason)) {
      const msg = hostsSettled.reason instanceof Error ? hostsSettled.reason.message : 'unavailable';
      partialWarnings.push(`Host inventory could not be loaded: ${msg}`);
    }

    if (appsSettled.status === SETTLED_STATUS.FULFILLED) {
      if (appsSettled.value?.data) deployApps.value = appsSettled.value.data;
    } else if (!isAbortError(appsSettled.reason)) {
      const msg = appsSettled.reason instanceof Error ? appsSettled.reason.message : 'unavailable';
      partialWarnings.push(`Deploy apps could not be loaded: ${msg}`);
    }

    if (regSettled.status === SETTLED_STATUS.FULFILLED) {
      if (regSettled.value?.data) registrySources.value = regSettled.value.data;
    } else if (!isAbortError(regSettled.reason)) {
      const msg = regSettled.reason instanceof Error ? regSettled.reason.message : 'unavailable';
      partialWarnings.push(`Registry sources could not be loaded: ${msg}`);
    }

    if (traceSettled.status === SETTLED_STATUS.FULFILLED) {
      if (traceSettled.value?.data) traceabilityRows.value = traceSettled.value.data.items ?? [];
    } else if (!isAbortError(traceSettled.reason)) {
      const msg = traceSettled.reason instanceof Error ? traceSettled.reason.message : 'unavailable';
      partialWarnings.push(`Release traceability could not be loaded: ${msg}`);
    }

    loadWarnings.value = partialWarnings;

    if (!registryOptions.value.some((o) => o.key === selectedSourceKey.value)) {
      const preferred =
        registryOptions.value.find((o) => o.hasLocal5000) ?? registryOptions.value[0] ?? null;
      selectedSourceKey.value = preferred?.key ?? '';
    }
  } catch (err) {
    if (isAbortError(err) || myEpoch !== loadEpoch) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to load CI/CD overview.';
  } finally {
    if (myEpoch === loadEpoch) loading.value = false;
  }
}

watch(
  () => selectedSource.value?.key ?? '',
  (nextKey, prevKey) => {
    if (nextKey === prevKey) return;
    clearExplorerDrilldown();
    customEndpointUrl.value = selectedSource.value?.endpointUrl ?? '';
    allowPrivateLan.value = false;
  },
);

watch(
  () => route.query.tab,
  (raw) => {
    if (isAllowedTab(raw)) activeTab.value = raw;
  },
);

watch(visibleTabKey, () => {
  if (!isAllowedTab(activeTab.value)) activeTab.value = defaultTab();
});

watch(
  [() => auth.workspaceId, canReadDeploy, canReadDocker, canReadHosts],
  () => {
    clearExplorerDrilldown();
    selectedSourceKey.value = '';
    void loadAll();
  },
  { immediate: true },
);

onUnmounted(() => {
  loadEpoch += 1;
  loadCtrl?.abort();
  loadCtrl = null;
  abortRegistryRequests();
});
</script>

<template>
  <main class="view-container" data-testid="cicd-center-view">
    <PageHeader
      title="CI/CD & Registries"
      description="Blue-Green Git-to-Deploy pipelines, OCI Container Registry v2 Explorer, and commit-to-release traceability."
    >
      <template #actions>
        <router-link to="/github" class="btn btn-ghost btn-sm">
          <BaseIcon name="git-branch" :size="14" />
          <span>GitHub Hub</span>
        </router-link>
        <button
          type="button"
          class="btn btn-secondary btn-sm"
          data-testid="cicd-refresh-btn"
          :disabled="loading"
          @click="loadAll"
        >
          <span v-if="loading" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="refresh" :size="14" />
          <span>Refresh</span>
        </button>
      </template>
    </PageHeader>

    <KpiTelemetryRibbon :items="kpiItems" aria-label="CI/CD Summary" />

    <div v-if="errorMessage" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" />
      <span class="flex-1">{{ errorMessage }}</span>
      <button type="button" class="btn btn-ghost btn-xs" @click="loadAll">Retry</button>
    </div>

    <div
      v-if="loadWarnings.length > 0"
      class="warning-banner"
      role="status"
      data-testid="cicd-warnings-banner"
    >
      <div class="warning-head">
        <BaseIcon name="alert-triangle" :size="15" />
        <strong>Partial data warnings ({{ loadWarnings.length }})</strong>
      </div>
      <ul class="warning-list">
        <li v-for="(w, idx) in loadWarnings" :key="idx">{{ w }}</li>
      </ul>
    </div>

    <EmptyState
      v-if="visibleTabs.length === 0"
      icon="layers"
      title="CI/CD access restricted"
      description="Your IAM policy does not grant deploy:read or docker:read."
    />

    <template v-else>
      <UnderlineTabs
        :tabs="visibleTabs"
        :model-value="activeTab"
        @update:model-value="selectTab"
      />

      <!-- TAB 1: BLUE-GREEN RELEASE PIPELINES -->
      <GitDeployAppsPanel
        v-if="activeTab === CICD_TAB.PIPELINES && canReadDeploy"
        :hosts="hosts"
        :is-admin="auth.isAdmin"
        :is-operator-or-higher="auth.isOperatorOrHigher"
        :workspace-id="auth.workspaceId"
      />

      <!-- TAB 2: CONTAINER REGISTRY V2 EXPLORER -->
      <section v-else-if="activeTab === CICD_TAB.REGISTRIES" class="section-stack" data-testid="cicd-registries-tab">
        <div class="card reg-toolbar-card">
          <div class="reg-controls-grid">
            <div class="field-group is-full-width">
              <label :for="sourceSelectId" class="field-label">Registry Source</label>
              <select
                :id="sourceSelectId"
                v-model="selectedSourceKey"
                class="select"
                data-testid="registry-source-select"
              >
                <option v-if="registryOptions.length === 0" value="">No registry sources available</option>
                <option v-for="opt in registryOptions" :key="opt.key" :value="opt.key">
                  {{ opt.label }}
                </option>
              </select>
            </div>

            <div v-if="isNodeLocalSelected" class="field-group is-full-width">
              <label :for="endpointInputId" class="field-label">Node-Local Endpoint URL (Optional Override)</label>
              <input
                :id="endpointInputId"
                v-model="customEndpointUrl"
                type="text"
                class="input font-mono"
                placeholder="Auto-detected local registry endpoint"
                data-testid="registry-endpoint-input"
              />
            </div>
          </div>

          <div class="reg-toolbar-footer">
            <label v-if="isNodeLocalSelected" :for="allowLanId" class="switch-inline">
              <input :id="allowLanId" v-model="allowPrivateLan" type="checkbox" class="ui-switch" />
              <span>Allow Private LAN Registry Endpoint</span>
            </label>
            <span v-else class="sub-copy">
              Queries workspace registries via DNS-pinned SSRF-guarded HTTPS with zero redirect following.
            </span>

            <button
              type="button"
              class="btn btn-primary btn-sm"
              data-testid="registry-load-catalog-btn"
              :disabled="!canInspectRegistryV2 || !selectedSource || loadingCatalog"
              @click="handleLoadCatalog"
            >
              <span v-if="loadingCatalog" class="spinner" aria-hidden="true" />
              <BaseIcon v-else name="search" :size="13" />
              <span>{{ loadingCatalog ? 'Loading Catalog...' : 'Browse Catalog' }}</span>
            </button>
          </div>
        </div>

        <div v-if="!canInspectRegistryV2" class="alert-banner" role="status">
          <BaseIcon name="lock" :size="15" />
          <span>Inspecting Container Registry v2 catalogs, tags, and manifests requires <code>docker:read</code>.</span>
        </div>

        <div v-if="registryError" class="alert-banner" role="alert">
          <BaseIcon name="alert-circle" :size="15" />
          <span class="flex-1">{{ registryError }}</span>
        </div>

        <div class="reg-3pane" data-testid="registry-explorer-panes">
          <!-- Pane 1: Repositories -->
          <div class="card reg-pane">
            <div class="pane-head">
              <strong class="pane-title">1. Repositories</strong>
              <span class="badge badge-neutral font-mono">{{ catalog?.repositories.length ?? 0 }}</span>
            </div>
            <label :for="repoFilterId" class="sr-only">Filter repositories</label>
            <input
              :id="repoFilterId"
              v-model="repoFilter"
              type="search"
              class="input input-sm"
              placeholder="Filter repositories..."
            />
            <div class="pane-list">
              <div v-if="loadingCatalog" class="pane-empty">Loading /v2/_catalog...</div>
              <div v-else-if="!catalog" class="pane-empty">Select a source and click Browse Catalog.</div>
              <div v-else-if="filteredRepositories.length === 0" class="pane-empty">No repositories found.</div>
              <button
                v-for="repo in filteredRepositories"
                :key="repo"
                type="button"
                class="pane-item font-mono"
                :class="{ 'is-active': selectedRepo === repo }"
                :data-testid="`registry-repo-${repo}`"
                @click="handleSelectRepo(repo)"
              >
                <span class="truncate">{{ repo }}</span>
                <BaseIcon name="chevron-right" :size="13" />
              </button>
            </div>
          </div>

          <!-- Pane 2: Tags -->
          <div class="card reg-pane">
            <div class="pane-head">
              <strong class="pane-title">2. Tags</strong>
              <span class="badge badge-neutral font-mono">{{ tagsResult?.tags.length ?? 0 }}</span>
            </div>
            <label :for="tagFilterId" class="sr-only">Filter tags</label>
            <input
              :id="tagFilterId"
              v-model="tagFilter"
              type="search"
              class="input input-sm"
              placeholder="Filter tags..."
            />
            <div class="pane-list">
              <div v-if="loadingTags" class="pane-empty">Loading tags...</div>
              <div v-else-if="!selectedRepo" class="pane-empty">Select a repository to list tags.</div>
              <div v-else-if="filteredTags.length === 0" class="pane-empty">No tags matched.</div>
              <button
                v-for="tag in filteredTags"
                :key="tag"
                type="button"
                class="pane-item font-mono"
                :class="{ 'is-active': selectedTag === tag }"
                :data-testid="`registry-tag-${tag}`"
                @click="handleSelectTag(tag)"
              >
                <span class="truncate">{{ tag }}</span>
                <BaseIcon name="chevron-right" :size="13" />
              </button>
            </div>
          </div>

          <!-- Pane 3: OCI / Docker Manifest -->
          <div class="card reg-pane" data-testid="registry-manifest-pane">
            <div class="pane-head">
              <strong class="pane-title">3. OCI / Docker Manifest</strong>
              <CopyButton
                v-if="manifest && fullImageRef"
                :value="fullImageRef"
                label="Copy Image Ref"
                size="xs"
              />
            </div>

            <div v-if="loadingManifest" class="pane-empty">Inspecting manifest...</div>
            <div v-else-if="!manifest" class="pane-empty">Select a tag to inspect digest, platform, and layers.</div>
            <div v-else class="manifest-body">
              <div class="manifest-meta-row">
                <span class="field-label">Digest</span>
                <div class="digest-val font-mono">
                  <code :title="manifest.digest">{{ truncateDigest(manifest.digest, 24) }}</code>
                  <CopyButton :value="manifest.digest" size="xs" aria-label="Copy manifest digest" />
                </div>
              </div>
              <div class="manifest-grid font-mono">
                <div class="meta-cell">
                  <span class="sub-copy">Platform</span>
                  <strong>{{ manifest.os || '--' }} / {{ manifest.architecture || '--' }}</strong>
                </div>
                <div class="meta-cell">
                  <span class="sub-copy">Total Size</span>
                  <strong>{{ formatBytes(manifest.total_size_bytes) }}</strong>
                </div>
                <div class="meta-cell">
                  <span class="sub-copy">Layers</span>
                  <strong>{{ manifest.layer_count }} (v{{ manifest.schema_version }})</strong>
                </div>
              </div>
              <div class="sub-copy font-mono media-line">{{ manifest.media_type }}</div>

              <div class="layers-list">
                <div v-for="layer in manifest.layers" :key="layer.digest" class="layer-row font-mono">
                  <span class="truncate" :title="layer.digest">{{ truncateDigest(layer.digest, 22) }}</span>
                  <span class="sub-copy">{{ formatBytes(layer.size_bytes) }}</span>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      <!-- TAB 3: RELEASE TRACEABILITY -->
      <section v-else-if="activeTab === CICD_TAB.TRACEABILITY && canReadDeploy" class="section-stack" data-testid="cicd-traceability-tab">
        <div class="trace-toolbar">
          <span class="sub-copy">Commit-to-deployment traceability synced from GitHub, GitLab, and Gitea webhooks.</span>
          <router-link to="/github?tab=traceability" class="btn btn-secondary btn-xs">
            <BaseIcon name="external-link" :size="12" />
            <span>Open in GitHub Hub</span>
          </router-link>
        </div>

        <div class="table-scroll-wrapper">
          <table class="operational-table">
            <thead>
              <tr>
                <th scope="col">App</th>
                <th scope="col">Repository / Branch</th>
                <th scope="col">Sync State</th>
                <th scope="col">Latest Commit</th>
                <th scope="col">Latest Release</th>
                <th scope="col">Updated</th>
              </tr>
            </thead>
            <tbody>
              <tr v-if="loading && traceabilityRows.length === 0">
                <td colspan="6" class="empty-cell">Loading release traceability...</td>
              </tr>
              <tr v-else-if="traceabilityRows.length === 0">
                <td colspan="6" class="empty-cell">No deploy apps linked for traceability yet.</td>
              </tr>
              <tr v-for="row in traceabilityRows" :key="row.app_id">
                <td class="font-semibold">{{ row.app_name }}</td>
                <td class="font-mono">
                  <div>{{ row.repo_full_name || '--' }}</div>
                  <div class="sub-copy">{{ row.branch }}</div>
                </td>
                <td>
                  <span class="badge" :class="gitSyncStateBadgeClass(row.sync_state)">
                    {{ gitSyncStateLabel(row.sync_state) }}
                  </span>
                </td>
                <td class="font-mono">
                  {{ row.latest_delivery_commit_sha ? row.latest_delivery_commit_sha.slice(0, 8) : '--' }}
                </td>
                <td class="font-mono">
                  <template v-if="row.latest_release">
                    <span class="badge badge-neutral">{{ capitalizeLabel(row.latest_release.status) }}</span>
                    <span v-if="row.latest_release.target_slot" class="sub-copy">
                      · {{ row.latest_release.target_slot }}
                    </span>
                  </template>
                  <span v-else class="sub-copy">Never deployed</span>
                </td>
                <td class="font-mono">
                  {{ formatRelativeTime(row.latest_release?.started_at ?? row.latest_delivery_at) }}
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>
    </template>
  </main>
</template>

<style scoped>
.section-stack { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.reg-toolbar-card { padding: 14px; display: flex; flex-direction: column; gap: 12px; }
.reg-controls-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.reg-toolbar-footer { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.switch-inline { display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-caption); color: var(--text-secondary); cursor: pointer; }
.reg-3pane { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; align-items: stretch; }
.reg-pane { padding: 12px; display: flex; flex-direction: column; gap: 8px; min-width: 0; min-height: 360px; }
.pane-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.pane-title { font-size: var(--text-caption); font-weight: 600; color: var(--text-primary); }
.pane-list { display: flex; flex-direction: column; gap: 4px; max-height: 340px; overflow-y: auto; flex: 1; }
.pane-item {
  width: 100%; display: flex; align-items: center; justify-content: space-between; gap: 6px;
  padding: 7px 10px; border-radius: var(--rounded-md); border: 1px solid transparent;
  background: transparent; color: var(--text-primary); font-size: 12px; text-align: left; cursor: pointer;
}
.pane-item:hover { background-color: var(--bg-card-hover); }
.pane-item.is-active {
  background-color: var(--color-surface-active); border-color: var(--border-pill-sky); color: var(--fg-pill-sky);
}
.pane-empty { padding: 24px 10px; text-align: center; font-size: 12px; color: var(--text-muted); }
.manifest-body { display: flex; flex-direction: column; gap: 10px; min-width: 0; }
.manifest-meta-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.digest-val { display: inline-flex; align-items: center; gap: 6px; font-size: 11px; color: var(--text-primary); }
.manifest-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 8px; }
.meta-cell {
  padding: 8px; border-radius: var(--rounded-sm); background-color: var(--surface-1);
  border: 1px solid var(--color-border-subtle); display: flex; flex-direction: column; gap: 2px; font-size: 12px;
}
.media-line { overflow-wrap: anywhere; }
.layers-list { display: flex; flex-direction: column; gap: 4px; max-height: 180px; overflow-y: auto; }
.layer-row {
  display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 6px 8px;
  border-radius: var(--rounded-sm); background-color: var(--surface-1); border: 1px solid var(--color-border-row); font-size: 11px;
}
.trace-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.empty-cell { text-align: center; color: var(--text-muted); padding: 20px 12px; }
.warning-banner {
  padding: 10px 14px; border-radius: var(--rounded-md);
  background-color: var(--bg-pill-amber); border: 1px solid var(--border-pill-amber);
  color: var(--fg-pill-amber); display: flex; flex-direction: column; gap: 6px;
}
.warning-head { display: flex; align-items: center; gap: 8px; font-size: var(--text-body-sm); }
.warning-list { margin: 0; padding-left: 20px; font-size: var(--text-caption); display: flex; flex-direction: column; gap: 2px; }
@media (max-width: 1023.98px) {
  .reg-controls-grid, .reg-3pane, .manifest-grid { grid-template-columns: minmax(0, 1fr); }
}
@media (max-width: 767.98px) {
  .pane-item { min-height: 44px; }
}
</style>
