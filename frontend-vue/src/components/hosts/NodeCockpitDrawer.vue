<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import {
  buildHostPtyApprovalPayload,
  fetchHostDeepTelemetry,
  fetchHostSystemdUnits,
  type HostDeepTelemetrySnapshot,
  type HostSummaryDto,
  type SystemdUnitsSnapshot,
} from '@/api/hosts';
import { CAPABILITY, RESOURCE_KIND } from '@/api/iam';
import type { RescueModalTarget } from '@/api/k8sRescue';
import { useAuthStore } from '@/stores/authStore';
import {
  computeRatioPct,
  formatBytes,
  formatPct,
  isAbortError,
  runtimeLabel,
} from '@/utils/format';
import AgentLeaseQuickBar from '@/components/common/AgentLeaseQuickBar.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import MetricBar from '@/components/common/MetricBar.vue';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import { COCKPIT_TAB, type CockpitTabId } from '@/components/hosts/DiscoveredInfraBanner.vue';
import HostFileManagerPanel from '@/components/hosts/HostFileManagerPanel.vue';
import HostSecurityHardeningPanel from '@/components/hosts/HostSecurityHardeningPanel.vue';
import HostSocketSummaryCard from '@/components/hosts/HostSocketSummaryCard.vue';
import K8sNodeRescueDrawer from '@/components/hosts/K8sNodeRescueDrawer.vue';
import HostKernelJournalPanel from '@/components/hosts/diagnostics/HostKernelJournalPanel.vue';
import HostNetProbePanel from '@/components/hosts/diagnostics/HostNetProbePanel.vue';
import HostSshPosturePanel from '@/components/hosts/diagnostics/HostSshPosturePanel.vue';
import HostSysctlPanel from '@/components/hosts/diagnostics/HostSysctlPanel.vue';
import HostFirewallPanel from '@/components/hosts/sysops/HostFirewallPanel.vue';
import HostNginxPanel from '@/components/hosts/sysops/HostNginxPanel.vue';
import HostPackagesPanel from '@/components/hosts/sysops/HostPackagesPanel.vue';
import HostSchedulesPanel from '@/components/hosts/sysops/HostSchedulesPanel.vue';

const NETWORK_SUB = {
  SOCKETS_PROBE: 'sockets_probe',
  NGINX: 'nginx',
} as const;
type NetworkSubTab = (typeof NETWORK_SUB)[keyof typeof NETWORK_SUB];

const SERVICES_SUB = {
  SYSTEMD: 'systemd',
  PACKAGES: 'packages',
  SCHEDULES: 'schedules',
} as const;
type ServicesSubTab = (typeof SERVICES_SUB)[keyof typeof SERVICES_SUB];

const HARDENING_SUB = {
  HARDENING: 'hardening',
  FIREWALL: 'firewall',
  SYSCTL: 'sysctl',
  SSH_POSTURE: 'ssh_posture',
} as const;
type HardeningSubTab = (typeof HARDENING_SUB)[keyof typeof HARDENING_SUB];

const SYSTEMD_STATE = {
  ACTIVE: 'active',
  FAILED: 'failed',
} as const;

const PROCESS_FETCH_LIMIT = 20;
const UNIT_FETCH_LIMIT = 150;

const props = withDefaults(
  defineProps<{
    open: boolean;
    host: HostSummaryDto | null;
    initialTab?: CockpitTabId;
    isAdmin: boolean;
    isOperatorOrHigher: boolean;
    requireFourEyes?: boolean;
    workspaceId: string;
  }>(),
  {
    initialTab: COCKPIT_TAB.VITALS,
    requireFourEyes: false,
  },
);

const emit = defineEmits<{
  close: [];
  'tab-change': [tab: CockpitTabId];
  'open-pty': [host: HostSummaryDto, approvalRequestId?: string];
  'rotate-token': [host: HostSummaryDto];
  'toggle-drain': [host: HostSummaryDto];
  remediate: [target: RescueModalTarget];
}>();

const auth = useAuthStore();

const activeTab = ref<CockpitTabId>(props.initialTab);
const networkSubTab = ref<NetworkSubTab>(NETWORK_SUB.SOCKETS_PROBE);
const servicesSubTab = ref<ServicesSubTab>(SERVICES_SUB.SYSTEMD);
const hardeningSubTab = ref<HardeningSubTab>(HARDENING_SUB.HARDENING);
const dockOpen = ref(false);

const telemetryLoading = ref(false);
const telemetryError = ref<string | null>(null);
const telemetry = ref<HostDeepTelemetrySnapshot | null>(null);

const unitsLoading = ref(false);
const unitsError = ref<string | null>(null);
const unitsSnapshot = ref<SystemdUnitsSnapshot | null>(null);
const unitsSearch = ref('');
const ptyApprovalId = ref('');
const embeddedRescueRef = ref<InstanceType<typeof K8sNodeRescueDrawer> | null>(null);

let telemetryCtrl: AbortController | null = null;
let unitsCtrl: AbortController | null = null;
let telemetryEpoch = 0;
let unitsEpoch = 0;

const nodeScope = computed(() =>
  props.host
    ? {
        resourceKind: RESOURCE_KIND.NODE,
        resourceId: props.host.id,
        clusterId: props.host.cluster_id ?? null,
      }
    : undefined,
);

const canReadHosts = computed(() => auth.can(CAPABILITY.HOSTS_READ, nodeScope.value));
const canReadFiles = computed(() => auth.can(CAPABILITY.HOST_FILES_READ, nodeScope.value));
const canReadSysops = computed(() => auth.can(CAPABILITY.SYSOPS_READ, nodeScope.value));
const canReadNginx = computed(() => auth.can(CAPABILITY.NGINX_READ, nodeScope.value));
const canOpenPty = computed(() => auth.can(CAPABILITY.HOST_SHELL_PTY, nodeScope.value));
const canWriteHosts = computed(() => auth.can(CAPABILITY.HOSTS_WRITE, nodeScope.value));
const ptyApprovalPayload = computed<Record<string, unknown> | null>(() =>
  props.host ? buildHostPtyApprovalPayload(props.host.id) : null,
);
const showPtyFourEyes = computed(
  () =>
    props.isAdmin &&
    props.requireFourEyes &&
    !auth.canBypassFourEyes &&
    canOpenPty.value &&
    Boolean(props.host?.host_shell_enabled || props.host?.agent_shell_enabled),
);

const cockpitTabs = computed<readonly { id: CockpitTabId; label: string; icon: string }[]>(() => [
  { id: COCKPIT_TAB.VITALS, label: 'Vitals', icon: 'activity' },
  { id: COCKPIT_TAB.SERVICES, label: 'Services & Processes', icon: 'cpu' },
  { id: COCKPIT_TAB.NETWORK, label: 'Network & Nginx', icon: 'network' },
  { id: COCKPIT_TAB.FILES, label: 'Files & Disk', icon: 'folder' },
  { id: COCKPIT_TAB.HARDENING, label: 'Kernel & Hardening', icon: 'shield-check' },
  { id: COCKPIT_TAB.K8S_RESCUE, label: 'K8s Rescue v2', icon: 'wrench' },
]);

const singleHostList = computed<HostSummaryDto[]>(() => (props.host ? [props.host] : []));

const filteredUnits = computed(() => {
  const all = unitsSnapshot.value?.units ?? [];
  const q = unitsSearch.value.trim().toLowerCase();
  if (!q) return all;
  return all.filter(
    (u) =>
      u.unit.toLowerCase().includes(q) ||
      u.description.toLowerCase().includes(q) ||
      u.active_state.toLowerCase().includes(q),
  );
});

function formatLoadAvg(val: unknown): string {
  return typeof val === 'number' && Number.isFinite(val) ? val.toFixed(2) : '--';
}

function formatDurationSeconds(totalSecs: unknown): string {
  if (typeof totalSecs !== 'number' || !Number.isFinite(totalSecs)) return '--';
  const secs = Math.max(0, Math.floor(totalSecs));
  const days = Math.floor(secs / 86_400);
  const hours = Math.floor((secs % 86_400) / 3_600);
  const mins = Math.floor((secs % 3_600) / 60);
  if (days > 0) return `${days}d ${hours}h`;
  if (hours > 0) return `${hours}h ${mins}m`;
  return `${mins}m`;
}

const telemetryAvgCpuPct = computed<number | null>(() => {
  const cores = telemetry.value?.per_core_pct;
  if (!cores || cores.length === 0) return null;
  const sum = cores.reduce((acc, v) => acc + v, 0);
  return sum / cores.length;
});

const telemetryMemPct = computed<number | null>(() =>
  telemetry.value
    ? computeRatioPct(telemetry.value.mem_used_bytes, telemetry.value.mem_total_bytes)
    : null,
);

function unitTone(activeState: string): 'online' | 'offline' | 'warning' {
  const s = activeState.trim().toLowerCase();
  if (s === SYSTEMD_STATE.ACTIVE) return 'online';
  if (s === SYSTEMD_STATE.FAILED) return 'offline';
  return 'warning';
}

function abortInFlight(): void {
  telemetryEpoch += 1;
  unitsEpoch += 1;
  telemetryCtrl?.abort();
  unitsCtrl?.abort();
  telemetryCtrl = null;
  unitsCtrl = null;
  telemetryLoading.value = false;
  unitsLoading.value = false;
}

async function loadDeepTelemetry(): Promise<void> {
  const host = props.host;
  if (!host || !host.tunnel_connected || !canReadHosts.value) return;
  telemetryEpoch += 1;
  const epoch = telemetryEpoch;
  telemetryCtrl?.abort();
  const ctrl = new AbortController();
  telemetryCtrl = ctrl;
  telemetryLoading.value = true;
  telemetryError.value = null;
  try {
    const res = await fetchHostDeepTelemetry(host.id, {
      process_limit: PROCESS_FETCH_LIMIT,
      include_containers: true,
      signal: ctrl.signal,
    });
    if (epoch !== telemetryEpoch || ctrl.signal.aborted) return;
    telemetry.value = res.data && !Array.isArray(res.data) ? res.data : null;
  } catch (err) {
    if (isAbortError(err) || epoch !== telemetryEpoch) return;
    telemetryError.value =
      err instanceof Error ? err.message : 'Unable to probe live host vitals.';
  } finally {
    if (epoch === telemetryEpoch) telemetryLoading.value = false;
  }
}

async function loadSystemdUnits(): Promise<void> {
  const host = props.host;
  if (!host || !host.tunnel_connected || !canReadHosts.value) return;
  unitsEpoch += 1;
  const epoch = unitsEpoch;
  unitsCtrl?.abort();
  const ctrl = new AbortController();
  unitsCtrl = ctrl;
  unitsLoading.value = true;
  unitsError.value = null;
  try {
    const res = await fetchHostSystemdUnits(host.id, {
      limit: UNIT_FETCH_LIMIT,
      signal: ctrl.signal,
    });
    if (epoch !== unitsEpoch || ctrl.signal.aborted) return;
    unitsSnapshot.value = res.data;
  } catch (err) {
    if (isAbortError(err) || epoch !== unitsEpoch) return;
    unitsError.value =
      err instanceof Error ? err.message : 'Unable to load systemd units.';
  } finally {
    if (epoch === unitsEpoch) unitsLoading.value = false;
  }
}

function selectTab(tab: CockpitTabId): void {
  activeTab.value = tab;
  emit('tab-change', tab);
  if (tab === COCKPIT_TAB.VITALS && !telemetry.value && props.host?.tunnel_connected) {
    void loadDeepTelemetry();
  }
  if (tab === COCKPIT_TAB.SERVICES && !unitsSnapshot.value && props.host?.tunnel_connected) {
    void loadSystemdUnits();
  }
}

watch(
  () => props.initialTab,
  (nextTab) => {
    if (nextTab) activeTab.value = nextTab;
  },
);

watch(
  [() => props.open, () => props.host?.id ?? null, () => props.workspaceId],
  ([isOpen, hostId]) => {
    abortInFlight();
    telemetry.value = null;
    telemetryError.value = null;
    unitsSnapshot.value = null;
    unitsError.value = null;
    unitsSearch.value = '';
    ptyApprovalId.value = '';
    dockOpen.value = false;
    if (!isOpen || !hostId) return;
    activeTab.value = props.initialTab || COCKPIT_TAB.VITALS;
    if (props.host?.tunnel_connected) {
      if (activeTab.value === COCKPIT_TAB.VITALS) {
        void loadDeepTelemetry();
      } else if (activeTab.value === COCKPIT_TAB.SERVICES) {
        void loadSystemdUnits();
      }
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  abortInFlight();
});

defineExpose({
  reInspectRescue: () => embeddedRescueRef.value?.inspectHealth(),
});
</script>

<template>
  <SlideOverDrawer
    :open="open"
    :title="host ? `Node Cockpit · ${host.hostname}` : 'Node Cockpit'"
    :subtitle="
      host
        ? `${runtimeLabel(host.runtime_kind)} · ${host.os_arch ?? '--'} · Agent ${host.agent_version ?? '--'}`
        : undefined
    "
    width="min(1180px, 98vw)"
    @close="emit('close')"
  >
    <template v-if="host" #header-extra>
      <div class="cockpit-header-actions">
        <button
          v-if="canOpenPty"
          type="button"
          class="btn btn-secondary btn-sm"
          data-testid="drawer-open-pty-btn"
          :disabled="!host.tunnel_connected"
          @click="emit('open-pty', host, ptyApprovalId.trim() || undefined)"
        >
          <BaseIcon name="terminal" :size="13" />
          <span>Host Shell</span>
        </button>
        <button
          v-if="isAdmin && canWriteHosts"
          type="button"
          class="btn btn-secondary btn-sm"
          data-testid="cockpit-drain-btn"
          @click="emit('toggle-drain', host)"
        >
          <span>Drain Node</span>
        </button>
        <button
          v-if="isAdmin && canWriteHosts"
          type="button"
          class="btn btn-ghost btn-sm"
          data-testid="cockpit-rotate-token-btn"
          @click="emit('rotate-token', host)"
        >
          <BaseIcon name="key-round" :size="13" />
          <span>Rotate Token</span>
        </button>
      </div>
    </template>

    <div v-if="host" class="cockpit-shell" data-testid="node-cockpit-drawer">
      <div class="cockpit-meta-strip">
        <div class="cockpit-meta-left">
          <StatusDot :status="host.status" />
          <span class="badge badge-neutral font-mono">{{ host.id.slice(0, 8) }}</span>
          <CopyButton :value="host.id" size="xs" aria-label="Copy node UUID" />
          <span
            class="badge"
            :class="host.tunnel_connected ? 'badge-emerald' : 'badge-rose'"
          >
            {{ host.tunnel_connected ? 'Tunnel Connected' : 'Tunnel Offline' }}
          </span>
        </div>
        <div class="cockpit-meta-right font-mono">
          <span>CPU {{ formatPct(telemetryAvgCpuPct) }}</span>
          <span>·</span>
          <span>RAM {{ formatPct(telemetryMemPct) }}</span>
          <span v-if="host.tunnel_rtt_ms !== null">· RTT {{ host.tunnel_rtt_ms }}ms</span>
        </div>
      </div>

      <AgentLeaseQuickBar :node-id="host.id" :hostname="host.hostname" compact />

      <FourEyesApprovalBar
        v-if="showPtyFourEyes"
        v-model="ptyApprovalId"
        action-kind="host.pty"
        :target-id="host.id"
        :target-label="host.hostname"
        :payload="ptyApprovalPayload"
        :mandatory="true"
        :reason="`Open Host PTY session on ${host.hostname}`"
        input-test-id="pty-approval-id-input"
        queue-btn-test-id="detail-pty-queue-approval-btn"
      />

      <nav class="cockpit-tabs" role="tablist" aria-label="Node Cockpit Sections">
        <button
          v-for="tab in cockpitTabs"
          :key="tab.id"
          type="button"
          role="tab"
          class="cockpit-tab-btn"
          :class="{ 'is-active': activeTab === tab.id }"
          :aria-selected="activeTab === tab.id"
          :data-testid="`cockpit-tab-${tab.id}`"
          @click="selectTab(tab.id)"
        >
          <BaseIcon :name="tab.icon" :size="14" />
          <span>{{ tab.label }}</span>
        </button>
      </nav>

      <div class="cockpit-body">
        <!-- 1. VITALS -->
        <section v-if="activeTab === COCKPIT_TAB.VITALS" class="cockpit-pane" data-testid="cockpit-pane-vitals">
          <div class="pane-head">
            <span class="pane-title">Live Node Vitals &amp; Hardware</span>
            <button
              type="button"
              class="btn btn-secondary btn-xs"
              :disabled="telemetryLoading || !host.tunnel_connected"
              data-testid="cockpit-vitals-refresh-btn"
              @click="loadDeepTelemetry"
            >
              <BaseIcon name="refresh-cw" :size="12" />
              <span>{{ telemetryLoading ? 'Probing...' : 'Refresh Vitals' }}</span>
            </button>
          </div>

          <div v-if="telemetryError" class="alert-banner" role="alert">
            <BaseIcon name="alert-circle" :size="14" />
            <span>{{ telemetryError }}</span>
          </div>

          <div class="vitals-grid">
            <div class="vitals-card">
              <span class="vitals-label">CPU Utilization</span>
              <strong class="vitals-value font-mono">{{ formatPct(telemetryAvgCpuPct) }}</strong>
              <MetricBar :value="telemetryAvgCpuPct ?? 0" tone="auto" :show-value="false" label="CPU" />
              <span v-if="telemetry" class="vitals-meta font-mono">
                {{ telemetry.logical_cores ?? '--' }} cores · Load {{ formatLoadAvg(telemetry.load_1m) }} / {{ formatLoadAvg(telemetry.load_5m) }} / {{ formatLoadAvg(telemetry.load_15m) }}
              </span>
            </div>
            <div class="vitals-card">
              <span class="vitals-label">Memory</span>
              <strong class="vitals-value font-mono">{{ formatPct(telemetryMemPct) }}</strong>
              <MetricBar :value="telemetryMemPct ?? 0" tone="auto" :show-value="false" label="Memory" />
              <span v-if="telemetry" class="vitals-meta font-mono">
                {{ formatBytes(telemetry.mem_used_bytes) }} / {{ formatBytes(telemetry.mem_total_bytes) }}
              </span>
            </div>
            <div class="vitals-card">
              <span class="vitals-label">Kernel &amp; Uptime</span>
              <strong class="vitals-value font-mono">
                {{ telemetry ? formatDurationSeconds(telemetry.uptime_secs) : '--' }}
              </strong>
              <span class="vitals-meta font-mono">
                {{ telemetry?.kernel_version || host.os_arch || '--' }}
              </span>
            </div>
          </div>

          <div v-if="telemetry?.mounts?.length" class="pane-subsection">
            <h4 class="pane-subtitle">Filesystems</h4>
            <div class="table-scroll-wrapper">
              <table class="operational-table">
                <thead>
                  <tr>
                    <th>Mount</th>
                    <th>Filesystem</th>
                    <th>Used</th>
                    <th>Total</th>
                    <th>Usage</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="m in telemetry.mounts" :key="m.mount_point">
                    <td class="font-mono">{{ m.mount_point }}</td>
                    <td class="font-mono">{{ m.fs_type }}</td>
                    <td class="font-mono">{{ formatBytes(m.used_bytes) }}</td>
                    <td class="font-mono">{{ formatBytes(m.total_bytes) }}</td>
                    <td class="font-mono">{{ formatPct(computeRatioPct(m.used_bytes, m.total_bytes)) }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>

          <div v-if="telemetry?.top_processes?.length" class="pane-subsection">
            <h4 class="pane-subtitle">Top Processes</h4>
            <div class="table-scroll-wrapper">
              <table class="operational-table">
                <thead>
                  <tr>
                    <th>PID</th>
                    <th>Name</th>
                    <th>UID</th>
                    <th>CPU</th>
                    <th>RSS</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="proc in telemetry.top_processes.slice(0, 10)" :key="proc.pid">
                    <td class="font-mono">{{ proc.pid }}</td>
                    <td class="font-mono">{{ proc.name }}</td>
                    <td class="font-mono">{{ proc.uid }}</td>
                    <td class="font-mono">{{ formatPct(proc.cpu_pct) }}</td>
                    <td class="font-mono">{{ formatBytes(proc.rss_bytes) }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        </section>

        <!-- 2. SERVICES & PROCESSES -->
        <section v-else-if="activeTab === COCKPIT_TAB.SERVICES" class="cockpit-pane" data-testid="cockpit-pane-services">
          <div class="sub-pills">
            <button
              type="button"
              class="btn btn-xs"
              :class="servicesSubTab === SERVICES_SUB.SYSTEMD ? 'btn-primary' : 'btn-secondary'"
              @click="servicesSubTab = SERVICES_SUB.SYSTEMD"
            >
              Systemd Units
            </button>
            <button
              v-if="canReadSysops"
              type="button"
              class="btn btn-xs"
              :class="servicesSubTab === SERVICES_SUB.PACKAGES ? 'btn-primary' : 'btn-secondary'"
              @click="servicesSubTab = SERVICES_SUB.PACKAGES"
            >
              OS Packages
            </button>
            <button
              v-if="canReadSysops"
              type="button"
              class="btn btn-xs"
              :class="servicesSubTab === SERVICES_SUB.SCHEDULES ? 'btn-primary' : 'btn-secondary'"
              @click="servicesSubTab = SERVICES_SUB.SCHEDULES"
            >
              Cron &amp; Timers
            </button>
          </div>

          <template v-if="servicesSubTab === SERVICES_SUB.SYSTEMD">
            <div class="pane-head">
              <input
                v-model="unitsSearch"
                type="search"
                class="input cockpit-search"
                placeholder="Filter systemd units..."
                aria-label="Filter systemd units"
              />
              <button
                type="button"
                class="btn btn-secondary btn-xs"
                :disabled="unitsLoading || !host.tunnel_connected"
                @click="loadSystemdUnits"
              >
                <BaseIcon name="refresh-cw" :size="12" />
                <span>{{ unitsLoading ? 'Loading...' : 'Refresh Units' }}</span>
              </button>
            </div>
            <div v-if="unitsError" class="alert-banner" role="alert">
              <BaseIcon name="alert-circle" :size="14" />
              <span>{{ unitsError }}</span>
            </div>
            <div v-else-if="filteredUnits.length > 0" class="table-scroll-wrapper">
              <table class="operational-table">
                <thead>
                  <tr>
                    <th>Unit</th>
                    <th>State</th>
                    <th>Description</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="unit in filteredUnits.slice(0, 60)" :key="unit.unit">
                    <td class="font-mono">{{ unit.unit }}</td>
                    <td>
                      <StatusDot
                        :status="unit.active_state"
                        :variant="unitTone(unit.active_state)"
                        :label="`${unit.active_state} (${unit.sub_state})`"
                      />
                    </td>
                    <td>{{ unit.description || '--' }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
            <EmptyState
              v-else
              compact
              icon="cpu"
              title="No matching systemd units"
              description="Refresh units over the connected agent tunnel or adjust your filter."
            />
          </template>

          <HostPackagesPanel
            v-else-if="servicesSubTab === SERVICES_SUB.PACKAGES && canReadSysops"
            :host="host"
            :is-admin="isAdmin"
            :workspace-id="workspaceId"
          />

          <HostSchedulesPanel
            v-else-if="servicesSubTab === SERVICES_SUB.SCHEDULES && canReadSysops"
            :host="host"
            :is-admin="isAdmin"
            :workspace-id="workspaceId"
          />
        </section>

        <!-- 3. NETWORK & NGINX -->
        <section v-else-if="activeTab === COCKPIT_TAB.NETWORK" class="cockpit-pane" data-testid="cockpit-pane-network">
          <div class="sub-pills">
            <button
              type="button"
              class="btn btn-xs"
              :class="networkSubTab === NETWORK_SUB.SOCKETS_PROBE ? 'btn-primary' : 'btn-secondary'"
              @click="networkSubTab = NETWORK_SUB.SOCKETS_PROBE"
            >
              Sockets &amp; Net Probe
            </button>
            <button
              v-if="canReadNginx"
              type="button"
              class="btn btn-xs"
              :class="networkSubTab === NETWORK_SUB.NGINX ? 'btn-primary' : 'btn-secondary'"
              @click="networkSubTab = NETWORK_SUB.NGINX"
            >
              Nginx Proxy &amp; Traffic
            </button>
          </div>

          <template v-if="networkSubTab === NETWORK_SUB.SOCKETS_PROBE">
            <HostSocketSummaryCard :host="host" />
            <HostNetProbePanel v-if="canReadSysops" :host="host" :workspace-id="workspaceId" />
          </template>
          <HostNginxPanel
            v-else-if="networkSubTab === NETWORK_SUB.NGINX && canReadNginx"
            :host="host"
            :is-admin="isAdmin"
            :workspace-id="workspaceId"
          />
        </section>

        <!-- 4. FILES & DISK -->
        <section v-else-if="activeTab === COCKPIT_TAB.FILES" class="cockpit-pane" data-testid="cockpit-pane-files">
          <HostFileManagerPanel
            v-if="canReadFiles"
            :hosts="singleHostList"
            :is-admin="isAdmin"
            :initial-node-id="host.id"
            :workspace-id="workspaceId"
          />
          <EmptyState
            v-else
            compact
            icon="lock"
            title="Host File Browser Restricted"
            description="Requires host_files:read IAM capability on this node."
          />
        </section>

        <!-- 5. KERNEL & HARDENING -->
        <section v-else-if="activeTab === COCKPIT_TAB.HARDENING" class="cockpit-pane" data-testid="cockpit-pane-hardening">
          <div class="sub-pills">
            <button
              type="button"
              class="btn btn-xs"
              :class="hardeningSubTab === HARDENING_SUB.HARDENING ? 'btn-primary' : 'btn-secondary'"
              data-testid="hardening-sub-security"
              @click="hardeningSubTab = HARDENING_SUB.HARDENING"
            >
              Security Hardening
            </button>
            <button
              v-if="canReadSysops"
              type="button"
              class="btn btn-xs"
              :class="hardeningSubTab === HARDENING_SUB.FIREWALL ? 'btn-primary' : 'btn-secondary'"
              data-testid="hardening-sub-firewall"
              @click="hardeningSubTab = HARDENING_SUB.FIREWALL"
            >
              Firewall Rules
            </button>
            <button
              v-if="canReadSysops"
              type="button"
              class="btn btn-xs"
              :class="hardeningSubTab === HARDENING_SUB.SYSCTL ? 'btn-primary' : 'btn-secondary'"
              data-testid="hardening-sub-sysctl"
              @click="hardeningSubTab = HARDENING_SUB.SYSCTL"
            >
              Kernel Sysctl
            </button>
            <button
              v-if="canReadSysops"
              type="button"
              class="btn btn-xs"
              :class="hardeningSubTab === HARDENING_SUB.SSH_POSTURE ? 'btn-primary' : 'btn-secondary'"
              data-testid="hardening-sub-ssh"
              @click="hardeningSubTab = HARDENING_SUB.SSH_POSTURE"
            >
              SSH Posture
            </button>
          </div>

          <HostSecurityHardeningPanel
            v-if="hardeningSubTab === HARDENING_SUB.HARDENING"
            :host="host"
            :is-admin="isAdmin"
            :workspace-id="workspaceId"
          />
          <HostFirewallPanel
            v-else-if="hardeningSubTab === HARDENING_SUB.FIREWALL && canReadSysops"
            :host="host"
            :is-admin="isAdmin"
            :workspace-id="workspaceId"
          />
          <HostSysctlPanel
            v-else-if="hardeningSubTab === HARDENING_SUB.SYSCTL && canReadSysops"
            :host="host"
            :is-admin="isAdmin"
            :workspace-id="workspaceId"
          />
          <HostSshPosturePanel
            v-else-if="hardeningSubTab === HARDENING_SUB.SSH_POSTURE && canReadSysops"
            :host="host"
            :workspace-id="workspaceId"
          />
        </section>

        <!-- 6. K8S RESCUE V2 -->
        <section v-else-if="activeTab === COCKPIT_TAB.K8S_RESCUE" class="cockpit-pane" data-testid="cockpit-pane-k8s-rescue">
          <K8sNodeRescueDrawer
            v-if="canReadSysops"
            ref="embeddedRescueRef"
            embedded
            :open="open && activeTab === COCKPIT_TAB.K8S_RESCUE"
            :host="host"
            :is-admin="isAdmin"
            :is-operator-or-higher="isOperatorOrHigher"
            :require-four-eyes="requireFourEyes"
            @remediate="emit('remediate', $event)"
          />
          <EmptyState
            v-else
            compact
            icon="lock"
            title="Kubernetes Node Rescue Restricted"
            description="Requires sysops:read IAM capability on this node."
          />
        </section>
      </div>

      <!-- Collapsible Bottom Live Terminal / Journal Dock -->
      <div class="cockpit-dock" data-testid="cockpit-bottom-dock">
        <div class="cockpit-dock-bar">
          <button
            type="button"
            class="btn btn-ghost btn-xs cockpit-dock-toggle"
            data-testid="cockpit-dock-toggle-btn"
            :aria-expanded="dockOpen"
            @click="dockOpen = !dockOpen"
          >
            <BaseIcon :name="dockOpen ? 'chevron-down' : 'chevron-up'" :size="13" />
            <BaseIcon name="terminal" :size="13" />
            <span>Live Terminal / Kernel Journal Dock</span>
          </button>
          <button
            v-if="canOpenPty"
            type="button"
            class="btn btn-secondary btn-xs"
            data-testid="cockpit-dock-open-pty-btn"
            :disabled="!host.tunnel_connected"
            @click="emit('open-pty', host, ptyApprovalId.trim() || undefined)"
          >
            Open Interactive PTY
          </button>
        </div>
        <div v-if="dockOpen" class="cockpit-dock-body">
          <HostKernelJournalPanel
            v-if="canReadSysops"
            :host="host"
            :workspace-id="workspaceId"
          />
          <p v-else class="cockpit-dock-restricted">
            Kernel journal stream requires <code>sysops:read</code> capability on this node.
          </p>
        </div>
      </div>
    </div>
  </SlideOverDrawer>
</template>

<style scoped>
.cockpit-header-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.cockpit-shell {
  display: flex;
  flex-direction: column;
  gap: 12px;
  min-width: 0;
}

.cockpit-meta-strip {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
}

.cockpit-meta-left,
.cockpit-meta-right {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.cockpit-meta-right {
  font-size: var(--text-caption);
  color: var(--text-secondary);
  font-variant-numeric: tabular-nums;
}

.cockpit-tabs {
  display: flex;
  align-items: center;
  gap: 4px;
  border-bottom: 1px solid var(--color-border-subtle);
  overflow-x: auto;
  padding-bottom: 2px;
}

.cockpit-tab-btn {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: var(--control-h-md);
  padding: 0 12px;
  border: 0;
  border-bottom: 2px solid transparent;
  background: transparent;
  color: var(--text-secondary);
  font-size: var(--text-body-sm);
  font-weight: 500;
  white-space: nowrap;
  cursor: pointer;
}

.cockpit-tab-btn:hover {
  color: var(--text-primary);
}

.cockpit-tab-btn.is-active {
  color: var(--text-primary);
  border-bottom-color: var(--color-primary);
}

.cockpit-body {
  display: flex;
  flex-direction: column;
  gap: 12px;
  min-width: 0;
}

.cockpit-pane {
  display: flex;
  flex-direction: column;
  gap: 12px;
  min-width: 0;
}

.pane-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.pane-title {
  font-size: var(--text-body-sm);
  font-weight: 600;
  color: var(--text-primary);
}

.pane-subtitle {
  margin: 0 0 6px;
  font-size: var(--text-caption);
  font-weight: 600;
  color: var(--text-secondary);
}

.pane-subsection {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.sub-pills {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.cockpit-search {
  max-width: 300px;
}

.vitals-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 10px;
}

.vitals-card {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 12px;
  border-radius: var(--rounded-md);
  background-color: var(--surface-1);
  border: 1px solid var(--color-border-subtle);
}

.vitals-label {
  font-size: 11px;
  font-weight: 600;
  color: var(--text-muted);
  text-transform: uppercase;
  letter-spacing: 0.04em;
}

.vitals-value {
  font-size: var(--text-title-sm);
  color: var(--text-primary);
  font-variant-numeric: tabular-nums;
}

.vitals-meta {
  font-size: 11px;
  color: var(--text-secondary);
}

.cockpit-dock {
  margin-top: 8px;
  border-radius: var(--rounded-md);
  background-color: var(--surface-1);
  border: 1px solid var(--color-border-elevated);
}

.cockpit-dock-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 6px 10px;
}

.cockpit-dock-toggle {
  font-weight: 600;
}

.cockpit-dock-body {
  padding: 10px;
  border-top: 1px solid var(--color-border-subtle);
  max-height: 360px;
  overflow-y: auto;
}

.cockpit-dock-restricted {
  margin: 0;
  font-size: var(--text-caption);
  color: var(--text-muted);
}

@media (max-width: 768px) {
  .vitals-grid {
    grid-template-columns: 1fr;
  }
}
</style>
