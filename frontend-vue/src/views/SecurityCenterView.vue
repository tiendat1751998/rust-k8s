<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import {
  listAllWorkspaceHosts,
  listClusters,
  type ClusterSummaryDto,
  type HostSummaryDto,
} from '@/api/hosts';
import { CAPABILITY } from '@/api/iam';
import {
  SECOPS_SEVERITY,
  getSecOpsOverview,
  secOpsCategoryLabel,
  secOpsSeverityBadgeClass,
  type HostSecOpsPostureSnapshot,
  type SecOpsOverviewDto,
} from '@/api/secops';
import BaseIcon from '@/components/common/BaseIcon.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import KpiTelemetryRibbon, { type KpiRibbonItem } from '@/components/common/KpiTelemetryRibbon.vue';
import PageHeader from '@/components/common/PageHeader.vue';
import UnderlineTabs, { type TabOption } from '@/components/common/UnderlineTabs.vue';
import ConfigDriftTab from '@/components/hosts/ConfigDriftTab.vue';
import SecOpsIntrusionTab from '@/components/secops/SecOpsIntrusionTab.vue';
import SecOpsPostureTab from '@/components/secops/SecOpsPostureTab.vue';
import { useAuthStore } from '@/stores/authStore';
import { capitalizeLabel, formatRelativeTime, isAbortError } from '@/utils/format';

const SECOPS_TAB = {
  POSTURE: 'posture',
  INTRUSION: 'intrusion',
  FIM_DRIFT: 'fim-drift',
  K8S_SEC: 'k8s-sec',
} as const;
const SETTLED_STATUS = { FULFILLED: 'fulfilled' } as const;
type SecOpsTab = (typeof SECOPS_TAB)[keyof typeof SECOPS_TAB];

const route = useRoute();
const router = useRouter();
const auth = useAuthStore();

const canReadHosts = computed(() => auth.can(CAPABILITY.HOSTS_READ));
const canReadSysops = computed(() => auth.can(CAPABILITY.SYSOPS_READ));
const canReadAlerts = computed(() => auth.can(CAPABILITY.ALERTS_READ));
const canReadK8s = computed(() => auth.can(CAPABILITY.K8S_READ));
const canReadOverview = computed(
  () => canReadHosts.value || canReadSysops.value || canReadAlerts.value || canReadK8s.value,
);
const canReadDrift = computed(() => canReadHosts.value || canReadK8s.value);

const overview = ref<SecOpsOverviewDto | null>(null);
const hosts = ref<HostSummaryDto[]>([]);
const clusters = ref<ClusterSummaryDto[]>([]);
const loading = ref(false);
const errorMessage = ref<string | null>(null);
const loadWarnings = ref<string[]>([]);
const intrusionFocusNodeId = ref<string>('');

const allWarnings = computed<string[]>(() => [
  ...(overview.value?.warnings ?? []),
  ...loadWarnings.value,
]);

let loadCtrl: AbortController | null = null;
let loadEpoch = 0;

const criticalFindingsCount = computed<number>(() => {
  const ov = overview.value;
  if (!ov) return 0;
  let total = 0;
  for (const node of ov.nodes) {
    for (const c of node.cis_checks) {
      if (c.severity === SECOPS_SEVERITY.CRITICAL) total += 1;
    }
  }
  for (const cl of ov.k8s_findings) {
    for (const f of cl.findings) {
      if (f.severity === SECOPS_SEVERITY.CRITICAL) total += 1;
    }
  }
  return total;
});

const totalActiveBans = computed<number>(() =>
  (overview.value?.nodes ?? []).reduce((sum, n) => sum + (n.active_ip_bans ?? 0), 0),
);

const totalSecurityPatches = computed<number>(() =>
  (overview.value?.nodes ?? []).reduce((sum, n) => sum + (n.security_upgradable ?? 0), 0),
);

const visibleTabs = computed<TabOption[]>(() => {
  const list: TabOption[] = [];
  if (canReadOverview.value) {
    list.push({
      id: SECOPS_TAB.POSTURE,
      label: 'Posture & CIS Compliance',
      count: overview.value?.nodes.length ?? null,
    });
  }
  if (canReadSysops.value) {
    list.push({
      id: SECOPS_TAB.INTRUSION,
      label: 'Intrusion Radar & IP Quarantine',
      count: totalActiveBans.value > 0 ? totalActiveBans.value : null,
    });
  }
  if (canReadDrift.value) {
    list.push({
      id: SECOPS_TAB.FIM_DRIFT,
      label: 'HIDS / FIM & Config Drift',
      count: overview.value?.drifted_baselines ?? null,
    });
  }
  if (canReadK8s.value) {
    list.push({
      id: SECOPS_TAB.K8S_SEC,
      label: 'K8s Pod Security & RBAC',
      count: overview.value?.k8s_findings.length ?? null,
    });
  }
  return list;
});

const visibleTabKey = computed(() => visibleTabs.value.map((t) => t.id).join(','));

function isAllowedTab(raw: unknown): raw is SecOpsTab {
  return typeof raw === 'string' && visibleTabs.value.some((t) => t.id === raw);
}

function defaultTab(): SecOpsTab {
  return (visibleTabs.value[0]?.id as SecOpsTab) ?? SECOPS_TAB.POSTURE;
}

const activeTab = ref<SecOpsTab>(
  isAllowedTab(route.query.tab) ? route.query.tab : defaultTab(),
);

function selectTab(next: string): void {
  if (!isAllowedTab(next)) return;
  activeTab.value = next;
  if (route.query.tab !== next) {
    void router.replace({ query: { ...route.query, tab: next } });
  }
}

const kpiItems = computed<KpiRibbonItem[]>(() => {
  const ov = overview.value;
  const scoreTone: KpiRibbonItem['tone'] = !ov
    ? 'neutral'
    : ov.score >= 85
      ? 'success'
      : ov.score >= 65
        ? 'warning'
        : 'danger';
  return [
    {
      key: 'fleet-score',
      label: 'Fleet Score',
      value: ov ? `${ov.score}/100 (${ov.grade})` : '--',
      subtitle: ov ? formatRelativeTime(ov.scanned_at) : undefined,
      tone: scoreTone,
      icon: 'shield-check',
      mutedZero: false,
    },
    {
      key: 'crit-findings',
      label: 'Critical Findings',
      value: ov ? criticalFindingsCount.value : '--',
      tone: criticalFindingsCount.value > 0 ? 'danger' : 'success',
      icon: 'shield-alert',
      mutedZero: false,
    },
    {
      key: 'open-incidents',
      label: 'Open Critical Incidents',
      value: ov ? ov.open_critical_incidents : '--',
      tone: (ov?.open_critical_incidents ?? 0) > 0 ? 'danger' : 'success',
      to: '/alerts',
      icon: 'alert-triangle',
    },
    {
      key: 'active-bans',
      label: 'Active IP Bans',
      value: ov ? totalActiveBans.value : '--',
      subtitle: `${totalSecurityPatches.value} sec patches`,
      tone: totalSecurityPatches.value > 0 ? 'warning' : 'neutral',
      icon: 'lock',
    },
  ];
});

async function loadOverview(): Promise<void> {
  loadEpoch += 1;
  const myEpoch = loadEpoch;
  loadCtrl?.abort();
  loadCtrl = null;

  if (!auth.isAuthenticated || !auth.workspaceId.trim() || !canReadOverview.value) {
    overview.value = null;
    hosts.value = [];
    clusters.value = [];
    loading.value = false;
    return;
  }

  const ctrl = new AbortController();
  loadCtrl = ctrl;
  loading.value = true;
  errorMessage.value = null;
  loadWarnings.value = [];

  try {
    const [ovSettled, hostsSettled, clustersSettled] = await Promise.allSettled([
      getSecOpsOverview(ctrl.signal),
      canReadHosts.value ? listAllWorkspaceHosts(ctrl.signal) : Promise.resolve(null),
      canReadK8s.value ? listClusters(100, ctrl.signal) : Promise.resolve(null),
    ]);
    if (myEpoch !== loadEpoch || ctrl.signal.aborted) return;

    const partialWarnings: string[] = [];
    if (ovSettled.status === SETTLED_STATUS.FULFILLED) {
      overview.value = ovSettled.value.data;
    } else if (!isAbortError(ovSettled.reason)) {
      throw ovSettled.reason;
    }

    if (hostsSettled.status === SETTLED_STATUS.FULFILLED) {
      if (hostsSettled.value?.data) hosts.value = hostsSettled.value.data;
    } else if (!isAbortError(hostsSettled.reason)) {
      const msg = hostsSettled.reason instanceof Error ? hostsSettled.reason.message : 'unavailable';
      partialWarnings.push(`Host inventory could not be loaded: ${msg}`);
    }

    if (clustersSettled.status === SETTLED_STATUS.FULFILLED) {
      if (clustersSettled.value?.data) clusters.value = clustersSettled.value.data;
    } else if (!isAbortError(clustersSettled.reason)) {
      const msg =
        clustersSettled.reason instanceof Error ? clustersSettled.reason.message : 'unavailable';
      partialWarnings.push(`Kubernetes clusters could not be loaded: ${msg}`);
    }

    loadWarnings.value = partialWarnings;
  } catch (err) {
    if (isAbortError(err) || myEpoch !== loadEpoch) return;
    errorMessage.value =
      err instanceof Error ? err.message : 'Failed to load fleet DevSecOps posture.';
  } finally {
    if (myEpoch === loadEpoch) loading.value = false;
  }
}

function handleNodeRescanned(nodeId: string, snap: HostSecOpsPostureSnapshot): void {
  if (!overview.value) return;
  overview.value = {
    ...overview.value,
    nodes: overview.value.nodes.map((n) =>
      n.node_id === nodeId
        ? {
            ...n,
            score: snap.score,
            grade: snap.grade,
            hardening_persisted: snap.hardening_persisted,
            active_ip_bans: snap.active_ip_bans,
            security_upgradable: snap.security_upgradable,
            reboot_required: snap.reboot_required,
            privileged_containers: snap.privileged_containers,
            cis_checks: snap.cis_checks,
          }
        : n,
    ),
  };
}

function handleOpenIntrusionForNode(nodeId: string): void {
  intrusionFocusNodeId.value = nodeId;
  if (canReadSysops.value) {
    selectTab(SECOPS_TAB.INTRUSION);
  }
}

watch(
  () => route.query.tab,
  (raw) => {
    if (isAllowedTab(raw)) activeTab.value = raw;
  },
);

watch(visibleTabKey, () => {
  if (!isAllowedTab(activeTab.value)) {
    activeTab.value = defaultTab();
  }
});

watch(
  [() => auth.workspaceId, canReadOverview, canReadHosts, canReadK8s],
  () => {
    intrusionFocusNodeId.value = '';
    void loadOverview();
  },
  { immediate: true },
);

onUnmounted(() => {
  loadEpoch += 1;
  loadCtrl?.abort();
  loadCtrl = null;
});
</script>

<template>
  <main class="view-container" data-testid="security-center-view">
    <PageHeader
      title="DevSecOps Center"
      description="Fleet CIS compliance posture, SSH/PAM intrusion quarantine, HIDS/FIM integrity, and Kubernetes Pod Security."
    >
      <template #actions>
        <button
          type="button"
          class="btn btn-secondary btn-sm"
          data-testid="secops-refresh-btn"
          :disabled="loading || !canReadOverview"
          @click="loadOverview"
        >
          <span v-if="loading" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="refresh" :size="14" />
          <span>Refresh Scan</span>
        </button>
      </template>
    </PageHeader>

    <KpiTelemetryRibbon :items="kpiItems" aria-label="DevSecOps Summary" />

    <div v-if="errorMessage" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" />
      <span class="flex-1">{{ errorMessage }}</span>
      <button type="button" class="btn btn-ghost btn-xs" @click="loadOverview">Retry</button>
    </div>

    <div
      v-if="allWarnings.length > 0"
      class="warning-banner"
      role="status"
      data-testid="secops-warnings-banner"
    >
      <div class="warning-head">
        <BaseIcon name="alert-triangle" :size="15" />
        <strong>Partial scan warnings ({{ allWarnings.length }})</strong>
      </div>
      <ul class="warning-list">
        <li v-for="(w, idx) in allWarnings" :key="idx">{{ w }}</li>
      </ul>
    </div>

    <EmptyState
      v-if="visibleTabs.length === 0"
      icon="lock"
      title="DevSecOps access restricted"
      description="Your workspace IAM policy does not grant hosts:read, sysops:read, alerts:read, or k8s:read."
    />

    <template v-else>
      <UnderlineTabs
        :tabs="visibleTabs"
        :model-value="activeTab"
        @update:model-value="selectTab"
      />

      <SecOpsPostureTab
        v-if="activeTab === SECOPS_TAB.POSTURE"
        :nodes="overview?.nodes ?? []"
        :loading="loading"
        @node-rescanned="handleNodeRescanned"
        @open-intrusion="handleOpenIntrusionForNode"
      />

      <SecOpsIntrusionTab
        v-else-if="activeTab === SECOPS_TAB.INTRUSION && canReadSysops"
        :nodes="overview?.nodes ?? []"
        :initial-node-id="intrusionFocusNodeId"
        @banlist-mutated="loadOverview"
      />

      <ConfigDriftTab
        v-else-if="activeTab === SECOPS_TAB.FIM_DRIFT && canReadDrift"
        :hosts="hosts"
        :clusters="clusters"
        :is-admin="auth.isAdmin"
        :is-operator-or-higher="auth.isOperatorOrHigher"
        :workspace-id="auth.workspaceId"
      />

      <section
        v-else-if="activeTab === SECOPS_TAB.K8S_SEC && canReadK8s"
        class="k8s-sec-stack"
        aria-label="Kubernetes Pod Security and RBAC"
        data-testid="secops-k8s-tab"
      >
        <div class="k8s-toolbar">
          <span class="sub-copy">
            Live Kubernetes Pod Security Standards (PSS) &amp; ClusterRoleBinding audit across connected clusters.
          </span>
          <router-link to="/workloads" class="btn btn-secondary btn-xs">
            <BaseIcon name="layers" :size="13" />
            <span>Open Workloads</span>
          </router-link>
        </div>

        <EmptyState
          v-if="!loading && (overview?.k8s_findings.length ?? 0) === 0"
          icon="shield-check"
          title="No Kubernetes clusters scanned"
          description="Connect a Kubernetes cluster in Hosts or verify k8s:read capability to audit PSS and RBAC posture."
          compact
        />

        <div v-for="cl in overview?.k8s_findings ?? []" :key="cl.cluster_id" class="card cluster-card">
          <div class="cluster-head">
            <div class="cluster-title-group">
              <strong class="cluster-name">{{ cl.cluster_name }}</strong>
              <span class="badge badge-neutral font-mono">{{ capitalizeLabel(cl.status) }}</span>
            </div>
            <div class="cluster-pills">
              <span
                class="badge font-mono"
                :class="cl.privileged_pods_count > 0 ? 'badge-rose' : 'badge-emerald'"
              >
                {{ cl.privileged_pods_count }} privileged pods
              </span>
              <span
                class="badge font-mono"
                :class="cl.pods_missing_limits_count > 0 ? 'badge-amber' : 'badge-emerald'"
              >
                {{ cl.pods_missing_limits_count }} missing limits
              </span>
              <span
                class="badge font-mono"
                :class="cl.dangerous_rbac_bindings_count > 0 ? 'badge-rose' : 'badge-emerald'"
              >
                {{ cl.dangerous_rbac_bindings_count }} dangerous RBAC
              </span>
            </div>
          </div>

          <div v-if="cl.findings.length === 0" class="pass-note">
            <BaseIcon name="check-circle" :size="14" />
            <span>No PSS or cluster-admin wildcard RBAC risks detected in this cluster.</span>
          </div>

          <div v-else class="table-scroll-wrapper">
            <table class="operational-table">
              <thead>
                <tr>
                  <th scope="col">Severity</th>
                  <th scope="col">Check</th>
                  <th scope="col">Category</th>
                  <th scope="col">Detail</th>
                  <th scope="col">Remediation</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="f in cl.findings" :key="f.check_id">
                  <td>
                    <span class="badge font-mono" :class="secOpsSeverityBadgeClass(f.severity)">
                      {{ capitalizeLabel(f.severity) }}
                    </span>
                  </td>
                  <td class="font-mono">{{ f.check_id }}</td>
                  <td><span class="badge badge-neutral">{{ secOpsCategoryLabel(f.category) }}</span></td>
                  <td class="detail-col">
                    <div class="finding-title">{{ f.title }}</div>
                    <div class="sub-copy">{{ f.detail }}</div>
                  </td>
                  <td class="detail-col"><span class="sub-copy">{{ f.remediation_hint }}</span></td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </section>
    </template>
  </main>
</template>

<style scoped>
.warning-banner {
  padding: 12px 14px; border-radius: var(--rounded-md);
  background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border);
  color: var(--color-status-warning); display: flex; flex-direction: column; gap: 6px;
  font-size: var(--text-caption);
}
.warning-head { display: inline-flex; align-items: center; gap: 6px; }
.warning-list { margin: 0; padding-left: 18px; color: var(--text-secondary); display: flex; flex-direction: column; gap: 2px; }
.k8s-sec-stack { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.k8s-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.cluster-card { padding: 14px; display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.cluster-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
.cluster-title-group, .cluster-pills { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.cluster-name { font-size: var(--text-title-sm); color: var(--text-primary); }
.pass-note {
  display: inline-flex; align-items: center; gap: 8px; padding: 10px 12px;
  border-radius: var(--rounded-md); background-color: var(--color-status-online-bg);
  color: var(--color-status-online); font-size: var(--text-caption);
}
.finding-title { font-weight: 600; color: var(--text-primary); margin-bottom: 2px; }
.detail-col { max-width: 340px; }
.sub-copy { font-size: 12px; color: var(--text-secondary); }
</style>
