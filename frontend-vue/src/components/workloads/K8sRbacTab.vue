<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, useId, watch } from 'vue';
import type { ClusterSummaryDto } from '@/api/hosts';
import {
  checkK8sRbacSar,
  getK8sRbac,
  type K8sRbacBindingSummaryDto,
  type K8sRbacCheckRequest,
  type K8sRbacCheckResponseDto,
  type K8sRbacInspectDto,
  type K8sRbacRoleSummaryDto,
} from '@/api/k8sExtended';
import BaseIcon from '@/components/common/BaseIcon.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import { isAbortError } from '@/utils/format';
import { FORM_SELECT_UI, PAGE_SELECT_UI } from '@/utils/selectUi';

const formSelectUi = { ...FORM_SELECT_UI };
const pageSelectUi = {
  ...PAGE_SELECT_UI,
  base: `${PAGE_SELECT_UI.base} max-md:h-11 max-md:min-h-11`,
};

type RbacMode = 'bindings' | 'sar';
type RbacRowKind = 'all' | 'Role' | 'RoleBinding' | 'ClusterRole' | 'ClusterRoleBinding' | 'ServiceAccount';

interface RbacRowItem {
  rowKey: string;
  kind: Exclude<RbacRowKind, 'all'>;
  name: string;
  namespace: string | null;
  summary: string;
  roleDetail?: K8sRbacRoleSummaryDto;
  bindingDetail?: K8sRbacBindingSummaryDto;
}

const props = defineProps<{
  clusters: ClusterSummaryDto[];
  selectedClusterId: string;
  selectedNamespace: string;
  workspaceId: string;
}>();

const uid = useId();
const sarNsId = `sar-ns-${uid}`;
const sarVerbId = `sar-verb-${uid}`;
const sarResId = `sar-res-${uid}`;
const sarGrpId = `sar-grp-${uid}`;
const sarNameId = `sar-name-${uid}`;
const sarSubId = `sar-sub-${uid}`;
const sarSaId = `sar-sa-${uid}`;
const sarUserId = `sar-user-${uid}`;
const sarGroupsId = `sar-groups-${uid}`;
const saListId = `sar-sa-list-${uid}`;

const mode = ref<RbacMode>('bindings');
const targetClusterId = ref('');
const namespaceFilter = ref('all');
const kindFilter = ref<RbacRowKind>('all');
const search = ref('');
const rbac = ref<K8sRbacInspectDto>({
  service_accounts: [],
  roles: [],
  role_bindings: [],
  cluster_roles: [],
  cluster_role_bindings: [],
});
const loading = ref(false);
const loadError = ref<string | null>(null);
const selectedEntry = ref<RbacRowItem | null>(null);

const sarNamespace = ref('');
const sarVerb = ref('get');
const sarResource = ref('pods');
const sarGroup = ref('');
const sarResourceName = ref('');
const sarSubresource = ref('');
const sarSubjectType = ref<'service_account' | 'user'>('service_account');
const sarServiceAccount = ref('');
const sarUser = ref('');
const sarGroupsRaw = ref('');
const sarSubmitting = ref(false);
const sarError = ref<string | null>(null);
const sarVerdict = ref<K8sRbacCheckResponseDto | null>(null);

let controller: AbortController | null = null;
let sarController: AbortController | null = null;
let loadEpoch = 0;

const asRbacRow = (row: Record<string, unknown>): RbacRowItem => row as unknown as RbacRowItem;

const k8sClusters = computed(() =>
  props.clusters.filter((c) => c.kind === 'kubernetes'),
);

const columns: TableColumn[] = [
  { key: 'kind', label: 'Kind' },
  { key: 'name', label: 'Name' },
  { key: 'namespace', label: 'Namespace', mono: true },
  { key: 'summary', label: 'Rules / Bindings' },
  { key: 'actions', label: 'Actions', align: 'right' },
];

const availableNamespaces = computed(() => {
  const set = new Set<string>();
  for (const sa of rbac.value.service_accounts) set.add(sa.namespace);
  for (const r of rbac.value.roles) if (r.namespace) set.add(r.namespace);
  for (const rb of rbac.value.role_bindings) if (rb.namespace) set.add(rb.namespace);
  if (props.selectedNamespace && props.selectedNamespace !== 'all') set.add(props.selectedNamespace);
  return Array.from(set).sort();
});

const clusterRolesOmittedNote = computed(
  () =>
    !loading.value &&
    rbac.value.cluster_roles.length === 0 &&
    rbac.value.cluster_role_bindings.length === 0,
);

const unifiedRows = computed<RbacRowItem[]>(() => {
  const items: RbacRowItem[] = [];
  for (const r of rbac.value.roles) {
    items.push({
      rowKey: `Role:${r.namespace ?? ''}:${r.name}`,
      kind: 'Role',
      name: r.name,
      namespace: r.namespace,
      summary: `${r.rules_count} rule${r.rules_count === 1 ? '' : 's'}`,
      roleDetail: r,
    });
  }
  for (const rb of rbac.value.role_bindings) {
    items.push({
      rowKey: `RoleBinding:${rb.namespace ?? ''}:${rb.name}`,
      kind: 'RoleBinding',
      name: rb.name,
      namespace: rb.namespace,
      summary: `${rb.role_ref?.kind ?? 'Role'}:${rb.role_ref?.name ?? '--'} → ${rb.subjects.length} subject${rb.subjects.length === 1 ? '' : 's'}`,
      bindingDetail: rb,
    });
  }
  for (const cr of rbac.value.cluster_roles) {
    items.push({
      rowKey: `ClusterRole:${cr.name}`,
      kind: 'ClusterRole',
      name: cr.name,
      namespace: null,
      summary: `${cr.rules_count} rule${cr.rules_count === 1 ? '' : 's'}`,
      roleDetail: cr,
    });
  }
  for (const crb of rbac.value.cluster_role_bindings) {
    items.push({
      rowKey: `ClusterRoleBinding:${crb.name}`,
      kind: 'ClusterRoleBinding',
      name: crb.name,
      namespace: null,
      summary: `${crb.role_ref?.kind ?? 'ClusterRole'}:${crb.role_ref?.name ?? '--'} → ${crb.subjects.length} subject${crb.subjects.length === 1 ? '' : 's'}`,
      bindingDetail: crb,
    });
  }
  for (const sa of rbac.value.service_accounts) {
    items.push({
      rowKey: `ServiceAccount:${sa.namespace}:${sa.name}`,
      kind: 'ServiceAccount',
      name: sa.name,
      namespace: sa.namespace,
      summary: `system:serviceaccount:${sa.namespace}:${sa.name}`,
    });
  }
  const q = search.value.trim().toLowerCase();
  return items.filter((item) => {
    if (kindFilter.value !== 'all' && item.kind !== kindFilter.value) return false;
    return (
      !q ||
      item.name.toLowerCase().includes(q) ||
      (item.namespace ?? '').toLowerCase().includes(q) ||
      item.summary.toLowerCase().includes(q)
    );
  });
});

const sarValidationError = computed(() => {
  if (!sarResource.value.trim()) return 'Resource is required (e.g., pods, configmaps, *).';
  if (sarSubjectType.value === 'service_account' && !sarServiceAccount.value.trim()) {
    return 'ServiceAccount name is required.';
  }
  if (sarSubjectType.value === 'user' && !sarUser.value.trim()) {
    return 'User subject is required.';
  }
  return null;
});

function syncClusterDefault(): void {
  if (props.selectedClusterId && props.selectedClusterId !== 'all') {
    targetClusterId.value = props.selectedClusterId;
    return;
  }
  if (!targetClusterId.value || !k8sClusters.value.some((c) => c.id === targetClusterId.value)) {
    const healthy = k8sClusters.value.find((c) => c.status === 'healthy');
    targetClusterId.value = healthy?.id ?? k8sClusters.value[0]?.id ?? '';
  }
}

async function loadRbac(): Promise<void> {
  if (k8sClusters.value.length === 0) {
    rbac.value = { service_accounts: [], roles: [], role_bindings: [], cluster_roles: [], cluster_role_bindings: [] };
    loading.value = false;
    loadError.value = null;
    return;
  }
  syncClusterDefault();
  controller?.abort();
  const reqCtrl = new AbortController();
  controller = reqCtrl;
  const epoch = ++loadEpoch;
  const wsAtStart = props.workspaceId;
  loading.value = true;
  loadError.value = null;

  try {
    const res = await getK8sRbac(
      {
        cluster_id: targetClusterId.value || undefined,
        namespace: namespaceFilter.value !== 'all' ? namespaceFilter.value : undefined,
      },
      reqCtrl.signal,
    );
    if (epoch !== loadEpoch || reqCtrl.signal.aborted || props.workspaceId !== wsAtStart) {
      return;
    }
    rbac.value = res.data ?? {
      service_accounts: [],
      roles: [],
      role_bindings: [],
      cluster_roles: [],
      cluster_role_bindings: [],
    };
  } catch (err) {
    if (isAbortError(err) || reqCtrl.signal.aborted || epoch !== loadEpoch) return;
    loadError.value = err instanceof Error ? err.message : 'Failed to load Kubernetes RBAC metadata.';
  } finally {
    if (epoch === loadEpoch) {
      loading.value = false;
    }
  }
}

async function submitSarCheck(): Promise<void> {
  if (sarSubmitting.value || sarValidationError.value) return;
  sarController?.abort();
  const reqCtrl = new AbortController();
  sarController = reqCtrl;
  const epochAtStart = loadEpoch;
  const wsAtStart = props.workspaceId;
  sarSubmitting.value = true;
  sarError.value = null;

  try {
    const groups = sarGroupsRaw.value
      .split(',')
      .map((g) => g.trim())
      .filter(Boolean);
    const payload: K8sRbacCheckRequest = {
      cluster_id: targetClusterId.value || undefined,
      namespace: sarNamespace.value.trim() || undefined,
      verb: sarVerb.value,
      resource: sarResource.value.trim(),
      group: sarGroup.value.trim() || undefined,
      name: sarResourceName.value.trim() || undefined,
      subresource: sarSubresource.value.trim() || undefined,
      ...(sarSubjectType.value === 'service_account'
        ? { service_account: sarServiceAccount.value.trim() }
        : { user: sarUser.value.trim() }),
      ...(groups.length > 0 ? { groups } : {}),
    };
    const res = await checkK8sRbacSar(payload, reqCtrl.signal);
    if (reqCtrl.signal.aborted || epochAtStart !== loadEpoch || props.workspaceId !== wsAtStart) {
      return;
    }
    sarVerdict.value = res.data;
  } catch (err) {
    if (isAbortError(err) || reqCtrl.signal.aborted || epochAtStart !== loadEpoch) return;
    sarError.value = err instanceof Error ? err.message : 'SubjectAccessReview check failed.';
  } finally {
    if (sarController === reqCtrl) {
      sarSubmitting.value = false;
    }
  }
}

watch(
  () => [props.selectedClusterId, props.clusters.length],
  () => {
    syncClusterDefault();
    void loadRbac();
  },
);

watch(
  () => props.selectedNamespace,
  (ns) => {
    namespaceFilter.value = ns || 'all';
    if (ns && ns !== 'all') sarNamespace.value = ns;
    void loadRbac();
  },
);

watch(
  () => props.workspaceId,
  (nextWs, prevWs) => {
    if (!nextWs || nextWs === prevWs) return;
    loadEpoch += 1;
    controller?.abort();
    sarController?.abort();
    rbac.value = { service_accounts: [], roles: [], role_bindings: [], cluster_roles: [], cluster_role_bindings: [] };
    selectedEntry.value = null;
    sarVerdict.value = null;
    sarError.value = null;
    loadError.value = null;
    targetClusterId.value = '';
    namespaceFilter.value = 'all';
    void loadRbac();
  },
);

onMounted(() => {
  syncClusterDefault();
  if (props.selectedNamespace && props.selectedNamespace !== 'all') {
    namespaceFilter.value = props.selectedNamespace;
    sarNamespace.value = props.selectedNamespace;
  }
  void loadRbac();
});

onUnmounted(() => {
  loadEpoch += 1;
  controller?.abort();
  sarController?.abort();
});

defineExpose({ refresh: loadRbac });
</script>

<template>
  <div class="rbac-tab">
    <EmptyState
      v-if="k8sClusters.length === 0"
      icon="shield"
      title="No Kubernetes Cluster Configured"
      description="Configure a Kubernetes cluster in Nodes & Clusters."
    >
      <template #actions>
        <router-link to="/hosts?tab=clusters" class="btn btn-secondary btn-sm">Configure Cluster</router-link>
      </template>
    </EmptyState>

    <template v-else>
      <div class="rbac-toolbar-head">
        <div class="segmented-control" role="group" aria-label="RBAC Workbench Modes">
          <button
            type="button"
            class="segmented-btn"
            :class="{ 'is-active': mode === 'bindings' }"
            data-testid="rbac-mode-bindings"
            :aria-pressed="mode === 'bindings'"
            @click="mode = 'bindings'"
          >
            Roles &amp; Bindings
          </button>
          <button
            type="button"
            class="segmented-btn"
            :class="{ 'is-active': mode === 'sar' }"
            data-testid="rbac-mode-sar"
            :aria-pressed="mode === 'sar'"
            @click="mode = 'sar'"
          >
            Access Check (SAR)
          </button>
        </div>

        <div class="cluster-ns-controls">
          <USelectMenu
            v-model="targetClusterId"
            :items="k8sClusters.map((c) => ({ value: c.id, label: c.name }))"
            value-key="value"
            label-key="label"
            :search-input="k8sClusters.length > 5"
            size="sm"
            color="neutral"
            variant="outline"
            data-testid="rbac-cluster-select"
            aria-label="RBAC cluster selector"
            :ui="pageSelectUi"
            @update:model-value="loadRbac"
          />
          <USelectMenu
            v-if="mode === 'bindings'"
            v-model="namespaceFilter"
            :items="[{ value: 'all', label: 'All Namespaces' }, ...availableNamespaces.map((ns) => ({ value: ns, label: ns }))]"
            value-key="value"
            label-key="label"
            :search-input="availableNamespaces.length > 5"
            size="sm"
            color="neutral"
            variant="outline"
            data-testid="rbac-ns-select"
            aria-label="RBAC namespace filter"
            :ui="pageSelectUi"
            @update:model-value="loadRbac"
          />
        </div>
      </div>

      <template v-if="mode === 'bindings'">
        <FilterToolbar v-model:search="search" search-placeholder="Search roles, bindings, service accounts...">
          <template #filters>
            <USelectMenu
              v-model="kindFilter"
              :items="[
                { value: 'all', label: 'All RBAC Kinds' },
                { value: 'Role', label: 'Roles' },
                { value: 'RoleBinding', label: 'RoleBindings' },
                { value: 'ClusterRole', label: 'ClusterRoles' },
                { value: 'ClusterRoleBinding', label: 'ClusterRoleBindings' },
                { value: 'ServiceAccount', label: 'ServiceAccounts' },
              ]"
              value-key="value"
              label-key="label"
              :search-input="false"
              size="sm"
              color="neutral"
              variant="outline"
              aria-label="RBAC kind filter"
              :ui="pageSelectUi"
            />
          </template>
        </FilterToolbar>

        <p v-if="clusterRolesOmittedNote" class="scope-note">
          <BaseIcon name="info" :size="14" />
          <span>Cluster-scoped ClusterRoles and ClusterRoleBindings are empty or omitted for namespace-restricted members.</span>
        </p>

        <OperationalTable
          :columns="columns"
          :rows="(unifiedRows as unknown as Record<string, unknown>[])"
          row-key="rowKey"
          :loading="loading"
          :error="loadError"
          empty-title="No RBAC entries found"
          empty-description="No RBAC objects match the current filter."
          @retry="loadRbac"
        >
          <template #empty>
            <EmptyState
              icon="shield"
              title="No RBAC entries found"
              description="No RBAC objects match the current filter."
            />
          </template>
          <template #cell-kind="{ row }">
            <span class="badge badge-k8s">{{ asRbacRow(row).kind }}</span>
          </template>
          <template #cell-name="{ row }"><span class="font-semibold">{{ asRbacRow(row).name }}</span></template>
          <template #cell-namespace="{ row }">{{ asRbacRow(row).namespace ?? 'Cluster-wide' }}</template>
          <template #cell-summary="{ row }"><span class="font-mono">{{ asRbacRow(row).summary }}</span></template>
          <template #cell-actions="{ row }">
            <button
              v-if="asRbacRow(row).roleDetail || asRbacRow(row).bindingDetail"
              type="button"
              class="btn btn-secondary btn-xs"
              @click="selectedEntry = asRbacRow(row)"
            >
              Inspect
            </button>
            <span v-else class="sub-cap">--</span>
          </template>
        </OperationalTable>
      </template>

      <form v-else class="sar-form" data-testid="rbac-sar-form" @submit.prevent="submitSarCheck">
        <div v-if="sarError" class="alert-banner" role="alert">
          <BaseIcon name="alert-circle" :size="16" /><span>{{ sarError }}</span>
        </div>

        <div class="sar-grid">
          <div class="field-group">
            <label :for="sarNsId" class="field-label">Namespace</label>
            <input
              :id="sarNsId"
              v-model="sarNamespace"
              data-testid="rbac-sar-ns-input"
              type="text"
              class="input font-mono"
              placeholder="apps"
            />
          </div>

          <div class="field-group">
            <span class="field-label">Verb</span>
            <USelectMenu
              :id="sarVerbId"
              v-model="sarVerb"
              :items="[
                { value: 'get', label: 'get' },
                { value: 'list', label: 'list' },
                { value: 'watch', label: 'watch' },
                { value: 'create', label: 'create' },
                { value: 'update', label: 'update' },
                { value: 'patch', label: 'patch' },
                { value: 'delete', label: 'delete' },
                { value: 'deletecollection', label: 'deletecollection' },
                { value: '*', label: '*' },
              ]"
              value-key="value"
              label-key="label"
              :search-input="false"
              size="sm"
              color="neutral"
              variant="outline"
              data-testid="rbac-sar-verb-select"
              aria-label="Verb"
              :ui="formSelectUi"
            />
          </div>

          <div class="field-group">
            <label :for="sarResId" class="field-label">Resource</label>
            <input
              :id="sarResId"
              v-model="sarResource"
              data-testid="rbac-sar-resource-input"
              type="text"
              class="input font-mono"
              placeholder="pods"
              required
            />
          </div>

          <div class="field-group">
            <label :for="sarGrpId" class="field-label">API Group</label>
            <input
              :id="sarGrpId"
              v-model="sarGroup"
              data-testid="rbac-sar-group-input"
              type="text"
              class="input font-mono"
              placeholder="apps"
            />
          </div>

          <div class="field-group">
            <label :for="sarNameId" class="field-label">Resource Name</label>
            <input
              :id="sarNameId"
              v-model="sarResourceName"
              data-testid="rbac-sar-name-input"
              type="text"
              class="input font-mono"
              placeholder="web-config"
            />
          </div>

          <div class="field-group">
            <label :for="sarSubId" class="field-label">Subresource</label>
            <input
              :id="sarSubId"
              v-model="sarSubresource"
              data-testid="rbac-sar-subresource-input"
              type="text"
              class="input font-mono"
              placeholder="log"
            />
          </div>
        </div>

        <div class="subject-row">
          <div class="segmented-control" role="group" aria-label="SAR Subject Kind">
            <button
              type="button"
              class="segmented-btn"
              :class="{ 'is-active': sarSubjectType === 'service_account' }"
              @click="sarSubjectType = 'service_account'"
            >
              ServiceAccount
            </button>
            <button
              type="button"
              class="segmented-btn"
              :class="{ 'is-active': sarSubjectType === 'user' }"
              @click="sarSubjectType = 'user'"
            >
              User
            </button>
          </div>

          <div v-if="sarSubjectType === 'service_account'" class="field-group subj-input">
            <label :for="sarSaId" class="field-label">ServiceAccount Name</label>
            <input
              :id="sarSaId"
              v-model="sarServiceAccount"
              data-testid="rbac-sar-sa-input"
              type="text"
              :list="saListId"
              class="input font-mono"
              placeholder="web-sa"
              required
            />
            <datalist :id="saListId">
              <option v-for="sa in rbac.service_accounts" :key="`${sa.namespace}:${sa.name}`" :value="sa.name">
                {{ sa.namespace }}/{{ sa.name }}
              </option>
            </datalist>
          </div>

          <div v-else class="field-group subj-input">
            <label :for="sarUserId" class="field-label">User Principal</label>
            <input
              :id="sarUserId"
              v-model="sarUser"
              data-testid="rbac-sar-user-input"
              type="text"
              class="input font-mono"
              placeholder="system:serviceaccount:apps:web-sa"
              required
            />
          </div>

          <div class="field-group subj-input">
            <label :for="sarGroupsId" class="field-label">Groups (Comma-Separated)</label>
            <input
              :id="sarGroupsId"
              v-model="sarGroupsRaw"
              data-testid="rbac-sar-groups-input"
              type="text"
              class="input font-mono"
              placeholder="system:serviceaccounts:apps"
            />
          </div>
        </div>

        <div class="sar-actions">
          <button
            type="submit"
            class="btn btn-primary"
            data-testid="rbac-sar-submit-btn"
            :disabled="sarSubmitting || Boolean(sarValidationError)"
          >
            <span v-if="sarSubmitting" class="spinner" aria-hidden="true" />
            <span>Check Access</span>
          </button>
        </div>

        <div
          v-if="sarVerdict"
          class="sar-verdict"
          :class="sarVerdict.allowed ? 'is-allowed' : 'is-denied'"
          data-testid="rbac-sar-verdict"
          role="status"
        >
          <BaseIcon :name="sarVerdict.allowed ? 'check-circle' : 'alert-circle'" :size="18" />
          <div class="verdict-copy">
            <strong>{{ sarVerdict.allowed ? 'Allowed' : 'Denied' }}</strong>
            <span class="font-mono">{{ sarVerdict.subject }}</span>
            <p v-if="sarVerdict.reason">{{ sarVerdict.reason }}</p>
            <p v-if="sarVerdict.evaluation_error">Evaluation error: {{ sarVerdict.evaluation_error }}</p>
          </div>
        </div>
      </form>

      <SlideOverDrawer
        :open="Boolean(selectedEntry)"
        :title="selectedEntry ? selectedEntry.name : 'RBAC Detail'"
        :subtitle="selectedEntry ? `${selectedEntry.kind} · ${selectedEntry.namespace ?? 'Cluster-wide'}` : undefined"
        @close="selectedEntry = null"
      >
        <div v-if="selectedEntry" class="drawer-stack">
          <template v-if="selectedEntry.roleDetail">
            <h3 class="section-cap font-mono">POLICY RULES ({{ selectedEntry.roleDetail.rules_count }})</h3>
            <pre class="code-pre font-mono">{{ JSON.stringify(selectedEntry.roleDetail.rules, null, 2) }}</pre>
          </template>
          <template v-else-if="selectedEntry.bindingDetail">
            <h3 class="section-cap font-mono">ROLE REFERENCE</h3>
            <pre class="code-pre font-mono">{{ JSON.stringify(selectedEntry.bindingDetail.role_ref, null, 2) }}</pre>
            <h3 class="section-cap font-mono">SUBJECTS ({{ selectedEntry.bindingDetail.subjects.length }})</h3>
            <pre class="code-pre font-mono">{{ JSON.stringify(selectedEntry.bindingDetail.subjects, null, 2) }}</pre>
          </template>
        </div>
      </SlideOverDrawer>
    </template>
  </div>
</template>

<style scoped>
.rbac-tab { display: flex; flex-direction: column; gap: 16px; min-width: 0; }
.rbac-toolbar-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.cluster-ns-controls { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.scope-note { display: flex; align-items: center; gap: 8px; font-size: var(--text-caption); color: var(--text-muted); }
.sub-cap { font-size: var(--text-caption); color: var(--text-muted); }
.sar-form {
  display: flex;
  flex-direction: column;
  gap: 16px;
  padding: 16px;
  background-color: var(--surface-2);
  border: 1px solid var(--color-border-subtle);
  border-radius: var(--rounded-xl);
  box-shadow: var(--shadow-card-specular);
}
.sar-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; }
.subject-row { display: flex; align-items: flex-end; gap: 12px; flex-wrap: wrap; }
.subj-input { flex: 1 1 220px; min-width: 0; }
.sar-actions { display: flex; justify-content: flex-start; }
.sar-verdict {
  display: flex;
  align-items: flex-start;
  gap: 12px;
  padding: 12px;
  border-radius: var(--rounded-md);
  border: 1px solid var(--color-border-subtle);
  font-size: var(--text-body-sm);
}
.sar-verdict.is-allowed {
  background-color: var(--color-status-online-bg);
  color: var(--color-status-online);
}
.sar-verdict.is-denied {
  background-color: var(--color-status-offline-bg);
  border-color: var(--color-status-offline-border);
  color: var(--color-status-offline);
}
.verdict-copy { display: flex; flex-direction: column; gap: 4px; }
.drawer-stack { display: flex; flex-direction: column; gap: 12px; }
.section-cap { font-size: 11px; font-weight: 600; color: var(--text-muted); }
.code-pre { margin: 0; padding: 12px; border-radius: var(--rounded-md); background-color: var(--bg-terminal); border: 1px solid var(--color-border-subtle); font-size: 12px; overflow-x: auto; white-space: pre-wrap; word-break: break-word; }
</style>
