<script setup lang="ts">
import { computed, ref, useId, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { NODE_LEASE_CAPABILITY } from '@/api/approvals';
import { DIAGNOSTICS_SUB_PANEL, type DiagnosticsSubPanelKind } from '@/api/hostDiagnostics';
import type { HostSummaryDto } from '@/api/hosts';
import { CAPABILITY } from '@/api/iam';
import { SYSOPS_PANEL, type SysOpsPanelKind } from '@/api/sysops';
import { useAuthStore } from '@/stores/authStore';
import AgentLeaseQuickBar from '@/components/common/AgentLeaseQuickBar.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import HostFirewallPanel from '@/components/hosts/sysops/HostFirewallPanel.vue';
import HostPackagesPanel from '@/components/hosts/sysops/HostPackagesPanel.vue';
import HostSchedulesPanel from '@/components/hosts/sysops/HostSchedulesPanel.vue';
import HostNginxPanel from '@/components/hosts/sysops/HostNginxPanel.vue';
import HostNetProbePanel from '@/components/hosts/diagnostics/HostNetProbePanel.vue';
import HostKernelJournalPanel from '@/components/hosts/diagnostics/HostKernelJournalPanel.vue';
import HostSysctlPanel from '@/components/hosts/diagnostics/HostSysctlPanel.vue';
import HostSshPosturePanel from '@/components/hosts/diagnostics/HostSshPosturePanel.vue';

type CombinedSysOpsPanelKind = SysOpsPanelKind | DiagnosticsSubPanelKind;

const SYSOPS_REQUIRED_CAPS = [
  NODE_LEASE_CAPABILITY.FIREWALL_AND_HARDENING,
  NODE_LEASE_CAPABILITY.SYSTEMD_MUTATE,
] as const;

const HOST_STATUS = {
  ONLINE: 'online',
} as const;

const SUB_TABS: ReadonlyArray<{ id: CombinedSysOpsPanelKind; label: string; icon: string }> = [
  { id: SYSOPS_PANEL.FIREWALL, label: 'Firewall', icon: 'shield' },
  { id: SYSOPS_PANEL.PACKAGES, label: 'OS Packages', icon: 'lucide:package' },
  { id: SYSOPS_PANEL.SCHEDULES, label: 'Cron & Timers', icon: 'lucide:clock' },
  { id: SYSOPS_PANEL.NGINX, label: 'Nginx Proxy', icon: 'globe' },
  { id: DIAGNOSTICS_SUB_PANEL.NET_PROBE, label: 'Net Probe', icon: 'network' },
  { id: DIAGNOSTICS_SUB_PANEL.KERNEL_JOURNAL, label: 'Kernel Journal', icon: 'terminal' },
  { id: DIAGNOSTICS_SUB_PANEL.SYSCTL, label: 'Sysctl', icon: 'wrench' },
  { id: DIAGNOSTICS_SUB_PANEL.SSH_POSTURE, label: 'SSH Posture', icon: 'key-round' },
];

function normalizePanel(raw: unknown): CombinedSysOpsPanelKind | null {
  if (raw === SYSOPS_PANEL.FIREWALL) return SYSOPS_PANEL.FIREWALL;
  if (raw === SYSOPS_PANEL.PACKAGES) return SYSOPS_PANEL.PACKAGES;
  if (raw === SYSOPS_PANEL.SCHEDULES) return SYSOPS_PANEL.SCHEDULES;
  if (raw === SYSOPS_PANEL.NGINX) return SYSOPS_PANEL.NGINX;
  if (raw === DIAGNOSTICS_SUB_PANEL.NET_PROBE) return DIAGNOSTICS_SUB_PANEL.NET_PROBE;
  if (raw === DIAGNOSTICS_SUB_PANEL.KERNEL_JOURNAL) return DIAGNOSTICS_SUB_PANEL.KERNEL_JOURNAL;
  if (raw === DIAGNOSTICS_SUB_PANEL.SYSCTL) return DIAGNOSTICS_SUB_PANEL.SYSCTL;
  if (raw === DIAGNOSTICS_SUB_PANEL.SSH_POSTURE) return DIAGNOSTICS_SUB_PANEL.SSH_POSTURE;
  return null;
}

const props = defineProps<{
  hosts: HostSummaryDto[];
  isAdmin: boolean;
  initialNodeId?: string;
  workspaceId: string;
}>();

const route = useRoute();
const router = useRouter();
const auth = useAuthStore();
const hostSelectId = `sysops-host-${useId()}`;

const canReadHosts = computed<boolean>(() => auth.can(CAPABILITY.HOSTS_READ));
const canReadSysOps = computed<boolean>(() => auth.can(CAPABILITY.SYSOPS_READ));
const canWriteSysOps = computed<boolean>(() => auth.can(CAPABILITY.SYSOPS_WRITE));
const canReadNginx = computed<boolean>(() => auth.can(CAPABILITY.NGINX_READ));
const canWriteNginx = computed<boolean>(() => auth.can(CAPABILITY.NGINX_WRITE));

const visibleSubTabs = computed(() =>
  SUB_TABS.filter((tab) => {
    if (tab.id === SYSOPS_PANEL.NGINX) return canReadNginx.value;
    if (tab.id === DIAGNOSTICS_SUB_PANEL.NET_PROBE) return canReadHosts.value;
    return canReadSysOps.value;
  }),
);
const visibleSubTabKey = computed(() => visibleSubTabs.value.map((t) => t.id).join(','));

function resolveAllowedPanel(raw: unknown): CombinedSysOpsPanelKind {
  const allowed = visibleSubTabs.value;
  const normalized = normalizePanel(raw);
  if (normalized && allowed.some((t) => t.id === normalized)) {
    return normalized;
  }
  return allowed[0]?.id ?? SYSOPS_PANEL.NGINX;
}

const selectedNodeId = ref('');
const activePanel = ref<CombinedSysOpsPanelKind>(resolveAllowedPanel(route.query.panel));

const canWriteActivePanel = computed<boolean>(() => {
  if (activePanel.value === SYSOPS_PANEL.NGINX) return canWriteNginx.value;
  if (
    activePanel.value === DIAGNOSTICS_SUB_PANEL.NET_PROBE ||
    activePanel.value === DIAGNOSTICS_SUB_PANEL.KERNEL_JOURNAL ||
    activePanel.value === DIAGNOSTICS_SUB_PANEL.SSH_POSTURE
  ) {
    return true;
  }
  if (activePanel.value === DIAGNOSTICS_SUB_PANEL.SYSCTL) {
    return (auth.isCustomPolicyOnly || (props.isAdmin && auth.isAdmin)) && canWriteSysOps.value;
  }
  return canWriteSysOps.value;
});

const firewallRef = ref<InstanceType<typeof HostFirewallPanel> | null>(null);
const packagesRef = ref<InstanceType<typeof HostPackagesPanel> | null>(null);
const schedulesRef = ref<InstanceType<typeof HostSchedulesPanel> | null>(null);
const nginxRef = ref<InstanceType<typeof HostNginxPanel> | null>(null);
const netProbeRef = ref<InstanceType<typeof HostNetProbePanel> | null>(null);
const kernelJournalRef = ref<InstanceType<typeof HostKernelJournalPanel> | null>(null);
const sysctlRef = ref<InstanceType<typeof HostSysctlPanel> | null>(null);
const sshPostureRef = ref<InstanceType<typeof HostSshPosturePanel> | null>(null);

const selectedHost = computed<HostSummaryDto | null>(
  () => props.hosts.find((h) => h.id === selectedNodeId.value) ?? null,
);

function syncUrl(nodeId: string, panel: CombinedSysOpsPanelKind): void {
  if (route.path !== '/hosts' || route.query.tab !== 'sysops') return;
  if (route.query.node === (nodeId || undefined) && route.query.panel === panel) return;
  void router.replace({
    query: { ...route.query, tab: 'sysops', node: nodeId || undefined, panel },
  });
}

function pickInitialNode(): void {
  const qNode = typeof route.query.node === 'string' ? route.query.node.trim() : '';
  if (qNode && props.hosts.some((h) => h.id === qNode)) {
    selectedNodeId.value = qNode;
    return;
  }
  const initNode = props.initialNodeId?.trim() ?? '';
  if (initNode && props.hosts.some((h) => h.id === initNode)) {
    selectedNodeId.value = initNode;
    return;
  }
  if (selectedNodeId.value && props.hosts.some((h) => h.id === selectedNodeId.value)) {
    return;
  }
  const preferred =
    props.hosts.find((h) => h.status === HOST_STATUS.ONLINE && h.sysops_enabled) ??
    props.hosts.find((h) => h.status === HOST_STATUS.ONLINE) ??
    props.hosts[0];
  selectedNodeId.value = preferred?.id ?? '';
}

function selectPanel(panel: CombinedSysOpsPanelKind): void {
  if (!visibleSubTabs.value.some((t) => t.id === panel)) return;
  activePanel.value = panel;
  syncUrl(selectedNodeId.value, panel);
}

function handleHostSelectChange(): void {
  syncUrl(selectedNodeId.value, activePanel.value);
}

function refresh(): void {
  if (activePanel.value === SYSOPS_PANEL.FIREWALL) {
    void firewallRef.value?.refresh();
  } else if (activePanel.value === SYSOPS_PANEL.PACKAGES) {
    void packagesRef.value?.refresh();
  } else if (activePanel.value === SYSOPS_PANEL.SCHEDULES) {
    void schedulesRef.value?.refresh();
  } else if (activePanel.value === SYSOPS_PANEL.NGINX) {
    void nginxRef.value?.refresh();
  } else if (activePanel.value === DIAGNOSTICS_SUB_PANEL.NET_PROBE) {
    netProbeRef.value?.refresh();
  } else if (activePanel.value === DIAGNOSTICS_SUB_PANEL.KERNEL_JOURNAL) {
    kernelJournalRef.value?.refresh();
  } else if (activePanel.value === DIAGNOSTICS_SUB_PANEL.SYSCTL) {
    sysctlRef.value?.refresh();
  } else if (activePanel.value === DIAGNOSTICS_SUB_PANEL.SSH_POSTURE) {
    sshPostureRef.value?.refresh();
  }
}

watch(
  () => props.hosts,
  () => {
    pickInitialNode();
  },
  { immediate: true },
);

watch(
  () => [route.query.node, props.initialNodeId] as const,
  ([qNode, initNode]) => {
    const requested =
      (typeof qNode === 'string' ? qNode.trim() : '') || (initNode?.trim() ?? '');
    if (requested && props.hosts.some((h) => h.id === requested) && selectedNodeId.value !== requested) {
      selectedNodeId.value = requested;
    }
  },
);

watch(
  () => route.query.panel,
  (qPanel) => {
    const resolved = resolveAllowedPanel(qPanel);
    if (resolved !== activePanel.value) {
      activePanel.value = resolved;
    }
    if (typeof qPanel === 'string' && visibleSubTabs.value.length > 0 && qPanel !== resolved) {
      syncUrl(selectedNodeId.value, resolved);
    }
  },
);

watch(visibleSubTabKey, () => {
  if (
    visibleSubTabs.value.length > 0 &&
    !visibleSubTabs.value.some((t) => t.id === activePanel.value)
  ) {
    const fallback = resolveAllowedPanel(route.query.panel);
    activePanel.value = fallback;
    syncUrl(selectedNodeId.value, fallback);
  }
});

watch(
  () => props.workspaceId,
  () => {
    selectedNodeId.value = '';
  },
);

defineExpose({ refresh });
</script>

<template>
  <div class="sysops-root" data-testid="host-sysops-panel">
    <div class="card sysops-bar">
      <div class="host-row">
        <div class="host-picker">
          <label :for="hostSelectId" class="field-label">Target Host</label>
          <select
            :id="hostSelectId"
            v-model="selectedNodeId"
            class="select select-sm font-mono"
            data-testid="sysops-host-select"
            @change="handleHostSelectChange"
          >
            <option v-if="hosts.length === 0" value="">No hosts enrolled</option>
            <option v-for="h in hosts" :key="h.id" :value="h.id">
              {{ h.hostname }} ({{ h.status }}{{ h.sysops_enabled ? ' · sysops enabled' : ' · sysops disabled' }})
            </option>
          </select>
        </div>

        <div v-if="selectedHost" class="posture-wrap">
          <span
            class="badge font-mono"
            :class="selectedHost.sysops_enabled ? 'badge-agent' : 'badge-amber'"
            data-testid="sysops-host-posture-badge"
          >
            {{ selectedHost.sysops_enabled ? 'System Ops Enabled' : 'Disabled on Agent' }}
          </span>
        </div>

        <div v-if="visibleSubTabs.length > 0" class="segmented-control sub-tabs" role="tablist" aria-label="Host System Ops panels">
          <button
            v-for="tab in visibleSubTabs"
            :key="tab.id"
            type="button"
            role="tab"
            class="segmented-btn sub-tab-btn"
            :class="{ 'is-active': activePanel === tab.id }"
            :aria-selected="activePanel === tab.id"
            :data-testid="`sysops-subtab-${tab.id}`"
            @click="selectPanel(tab.id)"
          >
            <BaseIcon :name="tab.icon" :size="13" />
            <span>{{ tab.label }}</span>
          </button>
        </div>
      </div>
    </div>

    <div v-if="visibleSubTabs.length > 0 && !canWriteActivePanel" class="readonly-banner" role="status" data-testid="sysops-readonly-banner">
      <BaseIcon name="lock" :size="14" />
      <span>
        {{
          activePanel === SYSOPS_PANEL.NGINX
            ? 'Read-only inspection mode — Nginx mutations require nginx:write permissions.'
            : 'Read-only inspection mode — Firewall, APT, and Cron mutations require sysops:write permissions.'
        }}
      </span>
    </div>

    <div v-if="selectedHost && selectedHost.sysops_enabled === false" class="sysops-lease-stack" role="status">
      <div class="warn-banner">
        <BaseIcon name="alert-triangle" :size="15" />
        <span>
          Zero-SSH System Ops guard: grant a signed capability lease on
          <strong class="font-mono">{{ selectedHost.hostname }}</strong> to unlock Firewall, APT, Cron, and Systemd mutations without SSH.
        </span>
      </div>
      <AgentLeaseQuickBar
        :node-id="selectedHost.id"
        :hostname="selectedHost.hostname"
        :required-capabilities="SYSOPS_REQUIRED_CAPS"
        compact
        test-id="sysops-lease-bar"
      />
    </div>

    <EmptyState
      v-if="visibleSubTabs.length === 0"
      icon="lock"
      title="No System Ops permissions"
      description="Your IAM policy does not grant sysops:read or nginx:read access on this workspace."
    />

    <EmptyState
      v-else-if="!selectedHost"
      icon="server"
      title="No host selected"
      description="Enroll an online Linux node with System Ops enabled to manage Firewall, OS Packages, Schedules, and Nginx."
    />

    <HostFirewallPanel
      v-else-if="activePanel === SYSOPS_PANEL.FIREWALL && canReadSysOps"
      ref="firewallRef"
      :host="selectedHost"
      :is-admin="canWriteSysOps"
      :workspace-id="workspaceId"
    />
    <HostPackagesPanel
      v-else-if="activePanel === SYSOPS_PANEL.PACKAGES && canReadSysOps"
      ref="packagesRef"
      :host="selectedHost"
      :is-admin="canWriteSysOps"
      :workspace-id="workspaceId"
    />
    <HostSchedulesPanel
      v-else-if="activePanel === SYSOPS_PANEL.SCHEDULES && canReadSysOps"
      ref="schedulesRef"
      :host="selectedHost"
      :is-admin="canWriteSysOps"
      :workspace-id="workspaceId"
    />
    <HostNginxPanel
      v-else-if="activePanel === SYSOPS_PANEL.NGINX && canReadNginx"
      ref="nginxRef"
      :host="selectedHost"
      :is-admin="canWriteNginx"
      :workspace-id="workspaceId"
    />
    <HostNetProbePanel
      v-else-if="activePanel === DIAGNOSTICS_SUB_PANEL.NET_PROBE && canReadHosts"
      ref="netProbeRef"
      :host="selectedHost"
      :workspace-id="workspaceId"
    />
    <HostKernelJournalPanel
      v-else-if="activePanel === DIAGNOSTICS_SUB_PANEL.KERNEL_JOURNAL && canReadSysOps"
      ref="kernelJournalRef"
      :host="selectedHost"
      :workspace-id="workspaceId"
    />
    <HostSysctlPanel
      v-else-if="activePanel === DIAGNOSTICS_SUB_PANEL.SYSCTL && canReadSysOps"
      ref="sysctlRef"
      :host="selectedHost"
      :is-admin="isAdmin || auth.isCustomPolicyOnly"
      :workspace-id="workspaceId"
    />
    <HostSshPosturePanel
      v-else-if="activePanel === DIAGNOSTICS_SUB_PANEL.SSH_POSTURE && canReadSysOps"
      ref="sshPostureRef"
      :host="selectedHost"
      :workspace-id="workspaceId"
    />
  </div>
</template>

<style scoped>
.sysops-root { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.sysops-bar { padding: 12px 16px; }
.host-row { display: flex; align-items: flex-end; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.host-picker { display: flex; flex-direction: column; gap: 4px; min-width: min(300px, 100%); flex: 1 1 260px; max-width: 420px; }
.posture-wrap { display: inline-flex; align-items: center; min-height: 32px; }
.sub-tabs { max-width: 100%; overflow-x: auto; }
.sub-tab-btn { display: inline-flex; align-items: center; gap: 6px; white-space: nowrap; }
.readonly-banner { display: flex; align-items: center; gap: 8px; padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--bg-pill-sky); border: 1px solid var(--border-pill-sky); color: var(--fg-pill-sky); font-size: var(--text-caption); }
.sysops-lease-stack { display: flex; flex-direction: column; gap: 8px; }
.warn-banner { display: flex; align-items: center; gap: 8px; padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); font-size: var(--text-caption); }
</style>
