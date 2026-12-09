<script setup lang="ts">
import { computed, ref, useId, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import type { HostSummaryDto } from '@/api/hosts';
import { SYSOPS_PANEL, type SysOpsPanelKind } from '@/api/sysops';
import BaseIcon from '@/components/common/BaseIcon.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import HostFirewallPanel from '@/components/hosts/sysops/HostFirewallPanel.vue';
import HostPackagesPanel from '@/components/hosts/sysops/HostPackagesPanel.vue';
import HostSchedulesPanel from '@/components/hosts/sysops/HostSchedulesPanel.vue';
import HostNginxPanel from '@/components/hosts/sysops/HostNginxPanel.vue';

const HOST_STATUS = {
  ONLINE: 'online',
} as const;

const SUB_TABS: ReadonlyArray<{ id: SysOpsPanelKind; label: string; icon: string }> = [
  { id: SYSOPS_PANEL.FIREWALL, label: 'Firewall', icon: 'shield' },
  { id: SYSOPS_PANEL.PACKAGES, label: 'OS Packages', icon: 'lucide:package' },
  { id: SYSOPS_PANEL.SCHEDULES, label: 'Cron & Timers', icon: 'lucide:clock' },
  { id: SYSOPS_PANEL.NGINX, label: 'Nginx Proxy', icon: 'globe' },
];

function normalizePanel(raw: unknown): SysOpsPanelKind {
  if (raw === SYSOPS_PANEL.PACKAGES) return SYSOPS_PANEL.PACKAGES;
  if (raw === SYSOPS_PANEL.SCHEDULES) return SYSOPS_PANEL.SCHEDULES;
  if (raw === SYSOPS_PANEL.NGINX) return SYSOPS_PANEL.NGINX;
  return SYSOPS_PANEL.FIREWALL;
}

const props = defineProps<{
  hosts: HostSummaryDto[];
  isAdmin: boolean;
  initialNodeId?: string;
  workspaceId: string;
}>();

const route = useRoute();
const router = useRouter();
const hostSelectId = `sysops-host-${useId()}`;

const selectedNodeId = ref('');
const activePanel = ref<SysOpsPanelKind>(normalizePanel(route.query.panel));

const firewallRef = ref<InstanceType<typeof HostFirewallPanel> | null>(null);
const packagesRef = ref<InstanceType<typeof HostPackagesPanel> | null>(null);
const schedulesRef = ref<InstanceType<typeof HostSchedulesPanel> | null>(null);
const nginxRef = ref<InstanceType<typeof HostNginxPanel> | null>(null);

const selectedHost = computed<HostSummaryDto | null>(
  () => props.hosts.find((h) => h.id === selectedNodeId.value) ?? null,
);

function syncUrl(nodeId: string, panel: SysOpsPanelKind): void {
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

function selectPanel(panel: SysOpsPanelKind): void {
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
  } else {
    void nginxRef.value?.refresh();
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
    const normalized = normalizePanel(qPanel);
    if (normalized !== activePanel.value) {
      activePanel.value = normalized;
    }
  },
);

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

        <div class="segmented-control sub-tabs" role="tablist" aria-label="Host System Ops panels">
          <button
            v-for="tab in SUB_TABS"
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

    <div v-if="!isAdmin" class="readonly-banner" role="status" data-testid="sysops-readonly-banner">
      <BaseIcon name="lock" :size="14" />
      <span>Read-only inspection mode — Firewall, APT, Cron, and Nginx mutations require Workspace Admin permissions.</span>
    </div>

    <div v-if="selectedHost && selectedHost.sysops_enabled === false" class="warn-banner" role="status">
      <BaseIcon name="alert-triangle" :size="15" />
      <span>
        <code>AGENT_ENABLE_SYSOPS=true</code> is not active on
        <strong class="font-mono">{{ selectedHost.hostname }}</strong>. Inspection or mutations may return 403 Forbidden until enabled in the node agent config.
      </span>
    </div>

    <EmptyState
      v-if="!selectedHost"
      icon="server"
      title="No host selected"
      description="Enroll an online Linux node with System Ops enabled to manage Firewall, OS Packages, Schedules, and Nginx."
    />

    <HostFirewallPanel
      v-else-if="activePanel === SYSOPS_PANEL.FIREWALL"
      ref="firewallRef"
      :host="selectedHost"
      :is-admin="isAdmin"
      :workspace-id="workspaceId"
    />
    <HostPackagesPanel
      v-else-if="activePanel === SYSOPS_PANEL.PACKAGES"
      ref="packagesRef"
      :host="selectedHost"
      :is-admin="isAdmin"
      :workspace-id="workspaceId"
    />
    <HostSchedulesPanel
      v-else-if="activePanel === SYSOPS_PANEL.SCHEDULES"
      ref="schedulesRef"
      :host="selectedHost"
      :is-admin="isAdmin"
      :workspace-id="workspaceId"
    />
    <HostNginxPanel
      v-else
      ref="nginxRef"
      :host="selectedHost"
      :is-admin="isAdmin"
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
.warn-banner { display: flex; align-items: center; gap: 8px; padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); font-size: var(--text-caption); }
</style>
