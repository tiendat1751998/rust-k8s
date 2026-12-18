<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import {
  NET_PROBE_KIND,
  TCP_SOCKET_STATE,
  type NetProbeKind,
} from '@/api/hostDiagnostics';
import { listAllWorkspaceHosts, type HostSummaryDto } from '@/api/hosts';
import { CAPABILITY } from '@/api/iam';
import {
  DEFAULT_FLEET_NETWORKING_WINDOW_SECS,
  MAX_MESH_PROBE_PAIRS,
  NETWORKING_WINDOW_OPTIONS,
  getNetworkingOverview,
  runNetworkingMeshProbe,
  type FleetNetworkingOverviewDto,
  type FleetNodeNetworkingDto,
  type MeshProbeBatchResponse,
  type MeshProbePairSpec,
} from '@/api/networking';
import type { NginxVhostTrafficDto } from '@/api/observabilityDash';
import BaseIcon from '@/components/common/BaseIcon.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import KpiTelemetryRibbon, { type KpiRibbonItem } from '@/components/common/KpiTelemetryRibbon.vue';
import PageHeader from '@/components/common/PageHeader.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import UnderlineTabs, { type TabOption } from '@/components/common/UnderlineTabs.vue';
import HostSocketSummaryCard from '@/components/hosts/HostSocketSummaryCard.vue';
import HostNetProbePanel from '@/components/hosts/diagnostics/HostNetProbePanel.vue';
import HostFirewallPanel from '@/components/hosts/sysops/HostFirewallPanel.vue';
import HostNginxPanel from '@/components/hosts/sysops/HostNginxPanel.vue';
import HostNginxTrafficPanel from '@/components/hosts/sysops/HostNginxTrafficPanel.vue';
import { useAuthStore } from '@/stores/authStore';
import {
  formatBytes,
  formatCertDaysRemaining,
  formatPct,
  formatRelativeTime,
  isAbortError,
} from '@/utils/format';

const NET_TAB = {
  INGRESS: 'ingress',
  NGINX: 'nginx',
  MESH_PROBE: 'mesh-probe',
  FIREWALLS: 'firewalls',
} as const;
type NetTab = (typeof NET_TAB)[keyof typeof NET_TAB];

const NODE_STATUS_VALUE = {
  ONLINE: 'online',
  DEGRADED: 'degraded',
  OFFLINE: 'offline',
} as const;

const SETTLED_STATUS = { FULFILLED: 'fulfilled' } as const;

const MESH_PRESETS: readonly { id: string; label: string; port: number }[] = [
  { id: 'k8s', label: 'K8s :6443', port: 6443 },
  { id: 'registry', label: 'Registry :5000', port: 5000 },
  { id: 'pg', label: 'PG :5432', port: 5432 },
  { id: 'redis', label: 'Redis :6379', port: 6379 },
];

const PROBE_KIND_OPTIONS: readonly { value: NetProbeKind; label: string }[] = [
  { value: NET_PROBE_KIND.TCP, label: 'TCP' },
  { value: NET_PROBE_KIND.DNS, label: 'DNS' },
  { value: NET_PROBE_KIND.TLS, label: 'TLS' },
  { value: NET_PROBE_KIND.HTTP, label: 'HTTP' },
];

const METADATA_IP_KEYS = ['ip_address', 'lan_ip', 'private_ip', 'host_ip', 'ip'] as const;

interface FlattenedVhostRow {
  rowKey: string;
  nodeId: string;
  hostname: string;
  vhost: NginxVhostTrafficDto;
  upstreamsHealthy: number;
  upstreamsTotal: number;
}

const route = useRoute();
const router = useRouter();
const auth = useAuthStore();
const uid = useId();
const windowSelectId = `net-win-${uid}`;
const nodeSelectId = `net-node-${uid}`;
const probeKindId = `mesh-kind-${uid}`;
const probeTargetId = `mesh-target-${uid}`;
const probePortId = `mesh-port-${uid}`;
const probePrivId = `mesh-priv-${uid}`;

const canReadNginx = computed(() => auth.can(CAPABILITY.NGINX_READ));
const canReadHosts = computed(() => auth.can(CAPABILITY.HOSTS_READ));
const canReadSysops = computed(() => auth.can(CAPABILITY.SYSOPS_READ));
const canReadOverview = computed(
  () => canReadNginx.value || canReadHosts.value || canReadSysops.value,
);
const canRunMeshProbe = computed(
  () =>
    (auth.isCustomPolicyOnly || auth.isOperatorOrHigher) &&
    (canReadHosts.value || canReadSysops.value),
);

const windowSecs = ref<number>(DEFAULT_FLEET_NETWORKING_WINDOW_SECS);
const overview = ref<FleetNetworkingOverviewDto | null>(null);
const hosts = ref<HostSummaryDto[]>([]);
const selectedNodeId = ref('');
const loading = ref(false);
const errorMessage = ref<string | null>(null);
const loadWarnings = ref<string[]>([]);

const allWarnings = computed<string[]>(() => [
  ...(overview.value?.warnings ?? []),
  ...loadWarnings.value,
]);

// Multi-Node Mesh Probe State
const meshSourceNodeIds = ref<string[]>([]);
const meshProbeKind = ref<NetProbeKind>(NET_PROBE_KIND.TCP);
const meshTarget = ref('');
const meshPortText = ref('6443');
const meshAllowPrivate = ref(true);
const meshRunning = ref(false);
const meshError = ref<string | null>(null);
const meshResponse = ref<MeshProbeBatchResponse | null>(null);

let loadCtrl: AbortController | null = null;
let probeCtrl: AbortController | null = null;
let loadEpoch = 0;
let probeSeq = 0;

const nodeChoices = computed<{ id: string; hostname: string; status: string }[]>(() => {
  const byId = new Map<string, { id: string; hostname: string; status: string }>();
  for (const h of hosts.value) {
    byId.set(h.id, { id: h.id, hostname: h.hostname, status: h.status });
  }
  for (const n of overview.value?.nodes ?? []) {
    if (!byId.has(n.node_id)) {
      byId.set(n.node_id, { id: n.node_id, hostname: n.hostname, status: n.status });
    }
  }
  return Array.from(byId.values()).sort((a, b) => a.hostname.localeCompare(b.hostname));
});

const selectedHost = computed<HostSummaryDto | null>(() => {
  const nid = selectedNodeId.value;
  if (!nid) return null;
  const full = hosts.value.find((h) => h.id === nid);
  if (full) return full;
  const summary = overview.value?.nodes.find((n) => n.node_id === nid);
  if (!summary) return null;
  return {
    id: summary.node_id,
    workspace_id: auth.workspaceId,
    cluster_id: null,
    hostname: summary.hostname,
    runtime_kind: 'bare_metal',
    status: summary.status,
    agent_version: null,
    os_arch: null,
    host_shell_enabled: false,
    last_heartbeat_at: null,
    checked_at: null,
    metadata: {},
    tunnel_connected: summary.status === NODE_STATUS_VALUE.ONLINE,
    tunnel_rtt_ms: null,
    dropped_logs_total: null,
    created_at: '',
    updated_at: '',
  };
});

const visibleTabs = computed<TabOption[]>(() => {
  const list: TabOption[] = [];
  if (canReadOverview.value) {
    list.push({
      id: NET_TAB.INGRESS,
      label: 'Fleet Ingress & Traffic',
      count: overview.value?.total_vhosts ?? null,
    });
  }
  if (canReadNginx.value) {
    list.push({ id: NET_TAB.NGINX, label: 'Nginx Vhosts & TLS' });
  }
  if (canReadHosts.value || canReadSysops.value) {
    list.push({ id: NET_TAB.MESH_PROBE, label: 'Multi-Node Mesh Probe' });
    list.push({
      id: NET_TAB.FIREWALLS,
      label: 'Firewalls & Sockets',
      count: overview.value?.nodes.length ?? null,
    });
  }
  return list;
});

const visibleTabKey = computed(() => visibleTabs.value.map((t) => t.id).join(','));

function isAllowedTab(raw: unknown): raw is NetTab {
  return typeof raw === 'string' && visibleTabs.value.some((t) => t.id === raw);
}

function defaultTab(): NetTab {
  return (visibleTabs.value[0]?.id as NetTab) ?? NET_TAB.INGRESS;
}

const activeTab = ref<NetTab>(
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
  return [
    {
      key: 'vhosts',
      label: 'Domains / Vhosts',
      value: ov ? ov.total_vhosts : '--',
      subtitle: ov ? formatRelativeTime(ov.collected_at) : undefined,
      tone: 'neutral',
      icon: 'globe',
    },
    {
      key: 'rps',
      label: 'Fleet RPS',
      value: ov ? ov.total_rps.toFixed(2) : '--',
      tone: 'neutral',
      icon: 'activity',
    },
    {
      key: 'err-5xx',
      label: 'Avg 5xx Rate',
      value: ov ? formatPct(ov.avg_5xx_rate_pct, 2) : '--',
      tone: !ov ? 'neutral' : ov.avg_5xx_rate_pct >= 5 ? 'danger' : ov.avg_5xx_rate_pct > 0 ? 'warning' : 'success',
      icon: 'alert-triangle',
    },
    {
      key: 'sockets',
      label: 'Listening / Established',
      value: ov ? `${ov.total_listening_sockets} / ${ov.total_established_sockets}` : '--',
      tone: 'neutral',
      icon: 'network',
    },
  ];
});

const fleetVhosts = computed<FlattenedVhostRow[]>(() => {
  const rows: FlattenedVhostRow[] = [];
  for (const node of overview.value?.nodes ?? []) {
    for (const vhost of node.vhosts) {
      const upstreamsTotal = vhost.upstreams.length;
      const upstreamsHealthy = vhost.upstreams.filter((u) => u.reachable).length;
      rows.push({
        rowKey: `${node.node_id}:${vhost.vhost_name}`,
        nodeId: node.node_id,
        hostname: node.hostname,
        vhost,
        upstreamsHealthy,
        upstreamsTotal,
      });
    }
  }
  return rows.sort((a, b) => b.vhost.rps - a.vhost.rps || a.hostname.localeCompare(b.hostname));
});

const needsMeshPort = computed(
  () => meshProbeKind.value === NET_PROBE_KIND.TCP || meshProbeKind.value === NET_PROBE_KIND.TLS,
);

function statusDotTone(status: string): 'online' | 'warning' | 'offline' | 'neutral' {
  if (status === NODE_STATUS_VALUE.ONLINE) return 'online';
  if (status === NODE_STATUS_VALUE.DEGRADED) return 'warning';
  if (status === NODE_STATUS_VALUE.OFFLINE) return 'offline';
  return 'neutral';
}

function extractHostAddressHint(host: HostSummaryDto | undefined): string {
  if (!host) return '';
  const meta = host.metadata ?? {};
  for (const key of METADATA_IP_KEYS) {
    const val = meta[key];
    if (typeof val === 'string' && val.trim()) return val.trim();
  }
  return host.hostname;
}

function applyMeshPreset(port: number): void {
  meshProbeKind.value = NET_PROBE_KIND.TCP;
  meshPortText.value = String(port);
  meshAllowPrivate.value = true;
  meshError.value = null;

  const matchingNode = overview.value?.nodes.find((n) => n.listening_tcp_ports.includes(port));
  if (matchingNode) {
    const full = hosts.value.find((h) => h.id === matchingNode.node_id);
    const addr = extractHostAddressHint(full) || matchingNode.hostname;
    if (addr) {
      meshTarget.value = addr;
      return;
    }
  }
  if (!meshTarget.value.trim() && selectedHost.value) {
    meshTarget.value = extractHostAddressHint(selectedHost.value);
  }
}

function toggleMeshSourceNode(nodeId: string): void {
  if (meshSourceNodeIds.value.includes(nodeId)) {
    meshSourceNodeIds.value = meshSourceNodeIds.value.filter((id) => id !== nodeId);
  } else if (meshSourceNodeIds.value.length < MAX_MESH_PROBE_PAIRS) {
    meshSourceNodeIds.value = [...meshSourceNodeIds.value, nodeId];
  }
}

function selectAllOnlineMeshNodes(): void {
  meshSourceNodeIds.value = nodeChoices.value
    .filter((n) => n.status === NODE_STATUS_VALUE.ONLINE)
    .slice(0, MAX_MESH_PROBE_PAIRS)
    .map((n) => n.id);
}

function socketCountFor(node: FleetNodeNetworkingDto, key: 'established' | 'listen'): number {
  const states = node.socket_summary?.states;
  if (!states) return 0;
  return key === 'established'
    ? (states[TCP_SOCKET_STATE.ESTABLISHED] ?? 0)
    : (states[TCP_SOCKET_STATE.LISTEN] ?? 0);
}

async function loadOverview(): Promise<void> {
  loadEpoch += 1;
  const myEpoch = loadEpoch;
  loadCtrl?.abort();
  loadCtrl = null;

  if (!auth.isAuthenticated || !auth.workspaceId.trim() || !canReadOverview.value) {
    overview.value = null;
    hosts.value = [];
    loading.value = false;
    return;
  }

  const ctrl = new AbortController();
  loadCtrl = ctrl;
  loading.value = true;
  errorMessage.value = null;
  loadWarnings.value = [];

  try {
    const [ovSettled, hostsSettled] = await Promise.allSettled([
      getNetworkingOverview(windowSecs.value, ctrl.signal),
      canReadHosts.value ? listAllWorkspaceHosts(ctrl.signal) : Promise.resolve(null),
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
    loadWarnings.value = partialWarnings;

    if (!selectedNodeId.value || !nodeChoices.value.some((n) => n.id === selectedNodeId.value)) {
      const online = nodeChoices.value.find((n) => n.status === NODE_STATUS_VALUE.ONLINE);
      selectedNodeId.value = online?.id ?? nodeChoices.value[0]?.id ?? '';
    }
    if (meshSourceNodeIds.value.length === 0) {
      selectAllOnlineMeshNodes();
    }
  } catch (err) {
    if (isAbortError(err) || myEpoch !== loadEpoch) return;
    errorMessage.value =
      err instanceof Error ? err.message : 'Failed to load fleet networking overview.';
  } finally {
    if (myEpoch === loadEpoch) loading.value = false;
  }
}

async function handleRunMeshProbe(): Promise<void> {
  if (!canRunMeshProbe.value || meshRunning.value) return;
  const target = meshTarget.value.trim();
  if (meshSourceNodeIds.value.length === 0) {
    meshError.value = 'Select at least 1 source node to probe from.';
    return;
  }
  if (!target) {
    meshError.value = 'Enter a target hostname, IP address, or HTTP URL.';
    return;
  }
  let parsedPort: number | null = null;
  if (needsMeshPort.value) {
    const rawPort = String(meshPortText.value ?? '').trim();
    if (meshProbeKind.value === NET_PROBE_KIND.TCP || rawPort) {
      const n = Number.parseInt(rawPort, 10);
      if (!Number.isInteger(n) || n < 1 || n > 65535) {
        meshError.value = 'Enter a valid TCP/TLS port between 1 and 65535.';
        return;
      }
      parsedPort = n;
    }
  }

  probeSeq += 1;
  const myProbeSeq = probeSeq;
  probeCtrl?.abort();
  const ctrl = new AbortController();
  probeCtrl = ctrl;
  meshRunning.value = true;
  meshError.value = null;

  const probes: MeshProbePairSpec[] = meshSourceNodeIds.value
    .slice(0, MAX_MESH_PROBE_PAIRS)
    .map((sourceId) => ({
      source_node_id: sourceId,
      probe_kind: meshProbeKind.value,
      target,
      ...(parsedPort !== null ? { port: parsedPort } : {}),
      allow_private_targets: meshAllowPrivate.value,
    }));

  try {
    const res = await runNetworkingMeshProbe({ probes }, ctrl.signal);
    if (myProbeSeq !== probeSeq || ctrl.signal.aborted) return;
    meshResponse.value = res.data;
  } catch (err) {
    if (isAbortError(err) || myProbeSeq !== probeSeq) return;
    meshError.value = err instanceof Error ? err.message : 'Multi-node mesh probe failed.';
  } finally {
    if (probeCtrl === ctrl) probeCtrl = null;
    if (myProbeSeq === probeSeq) meshRunning.value = false;
  }
}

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
  () => auth.workspaceId,
  () => {
    probeSeq += 1;
    probeCtrl?.abort();
    probeCtrl = null;
    meshRunning.value = false;
    meshResponse.value = null;
    meshError.value = null;
    meshSourceNodeIds.value = [];
    selectedNodeId.value = '';
  },
);

watch(
  [() => auth.workspaceId, windowSecs, canReadOverview, canReadHosts],
  () => {
    void loadOverview();
  },
  { immediate: true },
);

onUnmounted(() => {
  loadEpoch += 1;
  probeSeq += 1;
  loadCtrl?.abort();
  loadCtrl = null;
  probeCtrl?.abort();
  probeCtrl = null;
  meshRunning.value = false;
});
</script>

<template>
  <main class="view-container" data-testid="networking-center-view">
    <PageHeader
      title="Networking Center"
      description="Cross-node Nginx ingress traffic, TLS certificate health, multi-node mesh probing, firewalls, and TCP socket posture."
    >
      <template #actions>
        <label :for="windowSelectId" class="sr-only">Traffic Window</label>
        <select
          :id="windowSelectId"
          v-model.number="windowSecs"
          class="select select-sm win-select"
          data-testid="net-window-select"
        >
          <option v-for="opt in NETWORKING_WINDOW_OPTIONS" :key="opt.secs" :value="opt.secs">
            Window: {{ opt.label }}
          </option>
        </select>

        <button
          type="button"
          class="btn btn-secondary btn-sm"
          data-testid="net-refresh-btn"
          :disabled="loading || !canReadOverview"
          @click="loadOverview"
        >
          <span v-if="loading" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="refresh" :size="14" />
          <span>Refresh</span>
        </button>
      </template>
    </PageHeader>

    <KpiTelemetryRibbon :items="kpiItems" aria-label="Fleet Networking Summary" />

    <div v-if="errorMessage" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" />
      <span class="flex-1">{{ errorMessage }}</span>
      <button type="button" class="btn btn-ghost btn-xs" @click="loadOverview">Retry</button>
    </div>

    <div
      v-if="allWarnings.length > 0"
      class="warning-banner"
      role="status"
      data-testid="net-warnings-banner"
    >
      <div class="warning-head">
        <BaseIcon name="alert-triangle" :size="15" />
        <strong>Partial networking inspection warnings ({{ allWarnings.length }})</strong>
      </div>
      <ul class="warning-list">
        <li v-for="(w, idx) in allWarnings" :key="idx">{{ w }}</li>
      </ul>
    </div>

    <div v-if="nodeChoices.length > 0" class="host-focus-bar">
      <label :for="nodeSelectId" class="field-label">Inspect Host:</label>
      <select
        :id="nodeSelectId"
        v-model="selectedNodeId"
        class="select select-sm focus-host-select"
        data-testid="net-host-select"
      >
        <option v-for="n in nodeChoices" :key="n.id" :value="n.id">
          {{ n.hostname }} ({{ n.status }})
        </option>
      </select>
    </div>

    <EmptyState
      v-if="visibleTabs.length === 0"
      icon="network"
      title="Networking Center access restricted"
      description="Your IAM policy does not grant nginx:read, hosts:read, or sysops:read."
    />

    <template v-else>
      <UnderlineTabs
        :tabs="visibleTabs"
        :model-value="activeTab"
        @update:model-value="selectTab"
      />

      <!-- TAB 1: FLEET INGRESS & TRAFFIC -->
      <section v-if="activeTab === NET_TAB.INGRESS" class="section-stack" data-testid="net-ingress-tab">
        <div class="table-scroll-wrapper">
          <table class="operational-table">
            <thead>
              <tr>
                <th scope="col">Host</th>
                <th scope="col">Vhost / Domains</th>
                <th scope="col" class="text-right">RPS</th>
                <th scope="col" class="text-right">5xx %</th>
                <th scope="col" class="text-right">Bytes Sent</th>
                <th scope="col">SSL Expiry</th>
                <th scope="col">Upstreams</th>
              </tr>
            </thead>
            <tbody>
              <tr v-if="loading && !overview">
                <td colspan="7" class="empty-cell">Collecting cross-node Nginx ingress telemetry...</td>
              </tr>
              <tr v-else-if="fleetVhosts.length === 0">
                <td colspan="7" class="empty-cell">No Nginx vhosts reported across online nodes.</td>
              </tr>
              <tr v-for="row in fleetVhosts" :key="row.rowKey">
                <td class="font-mono">{{ row.hostname }}</td>
                <td>
                  <div class="vhost-title font-mono">{{ row.vhost.vhost_name }}</div>
                  <div v-if="row.vhost.server_names.length" class="sub-copy font-mono">
                    {{ row.vhost.server_names.join(', ') }}
                  </div>
                </td>
                <td class="text-right font-mono">{{ row.vhost.rps.toFixed(2) }}</td>
                <td class="text-right font-mono">
                  <span
                    class="badge font-mono"
                    :class="row.vhost.server_error_rate_pct >= 5 ? 'badge-rose' : row.vhost.server_error_rate_pct > 0 ? 'badge-amber' : 'badge-emerald'"
                  >
                    {{ formatPct(row.vhost.server_error_rate_pct, 2) }}
                  </span>
                </td>
                <td class="text-right font-mono">{{ formatBytes(row.vhost.bytes_sent_total) }}</td>
                <td class="font-mono">{{ formatCertDaysRemaining(row.vhost.min_cert_days_remaining) }}</td>
                <td>
                  <span
                    v-if="row.upstreamsTotal > 0"
                    class="badge font-mono"
                    :class="row.upstreamsHealthy === row.upstreamsTotal ? 'badge-emerald' : 'badge-rose'"
                  >
                    {{ row.upstreamsHealthy }} / {{ row.upstreamsTotal }} healthy
                  </span>
                  <span v-else class="sub-copy">--</span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <HostNginxTrafficPanel
          v-if="selectedHost && canReadNginx"
          :host="selectedHost"
          :workspace-id="auth.workspaceId"
        />
      </section>

      <!-- TAB 2: NGINX VHOSTS & TLS -->
      <section v-else-if="activeTab === NET_TAB.NGINX && canReadNginx" class="section-stack" data-testid="net-nginx-tab">
        <HostNginxPanel
          :host="selectedHost"
          :is-admin="auth.isAdmin"
          :workspace-id="auth.workspaceId"
        />
      </section>

      <!-- TAB 3: MULTI-NODE MESH PROBE -->
      <section v-else-if="activeTab === NET_TAB.MESH_PROBE" class="section-stack" data-testid="net-mesh-tab">
        <div class="card probe-card">
          <div class="card-head">
            <h2 class="section-title">Multi-Node Mesh Reachability Matrix</h2>
            <div class="chip-row">
              <button
                v-for="preset in MESH_PRESETS"
                :key="preset.id"
                type="button"
                class="btn btn-secondary btn-xs font-mono"
                :data-testid="`mesh-preset-${preset.id}`"
                :disabled="!canRunMeshProbe || meshRunning"
                @click="applyMeshPreset(preset.port)"
              >
                {{ preset.label }}
              </button>
            </div>
          </div>

          <div class="source-nodes-block">
            <div class="source-nodes-head">
              <span class="field-label">
                Source Nodes ({{ meshSourceNodeIds.length }} / {{ MAX_MESH_PROBE_PAIRS }})
              </span>
              <div class="chip-row">
                <button
                  type="button"
                  class="btn btn-ghost btn-xs"
                  :disabled="meshRunning"
                  @click="selectAllOnlineMeshNodes"
                >
                  Select Online
                </button>
                <button
                  type="button"
                  class="btn btn-ghost btn-xs"
                  :disabled="meshRunning || meshSourceNodeIds.length === 0"
                  @click="meshSourceNodeIds = []"
                >
                  Clear
                </button>
              </div>
            </div>
            <div class="node-chips-grid">
              <button
                v-for="n in nodeChoices"
                :key="n.id"
                type="button"
                class="node-toggle-chip font-mono"
                :class="{ 'is-selected': meshSourceNodeIds.includes(n.id) }"
                :disabled="meshRunning"
                @click="toggleMeshSourceNode(n.id)"
              >
                <StatusDot :status="statusDotTone(n.status)" />
                <span>{{ n.hostname }}</span>
              </button>
            </div>
          </div>

          <div class="probe-form-grid">
            <div class="field-group is-full-width">
              <label :for="probeKindId" class="field-label">Probe Kind</label>
              <select
                :id="probeKindId"
                v-model="meshProbeKind"
                class="select"
                :disabled="!canRunMeshProbe || meshRunning"
                data-testid="mesh-kind-select"
              >
                <option v-for="k in PROBE_KIND_OPTIONS" :key="k.value" :value="k.value">
                  {{ k.label }}
                </option>
              </select>
            </div>

            <div class="field-group is-full-width">
              <label :for="probeTargetId" class="field-label">Target Host / IP / URL</label>
              <input
                :id="probeTargetId"
                v-model="meshTarget"
                type="text"
                class="input font-mono"
                :placeholder="meshProbeKind === NET_PROBE_KIND.HTTP ? 'https://example.com/healthz' : 'e.g. k8smater or LAN IP'"
                :disabled="!canRunMeshProbe || meshRunning"
                data-testid="mesh-target-input"
              />
            </div>

            <div v-if="needsMeshPort" class="field-group is-full-width">
              <label :for="probePortId" class="field-label">Port</label>
              <input
                :id="probePortId"
                v-model="meshPortText"
                type="number"
                min="1"
                max="65535"
                class="input font-mono"
                placeholder="6443"
                :disabled="!canRunMeshProbe || meshRunning"
                data-testid="mesh-port-input"
              />
            </div>
          </div>

          <div class="probe-footer">
            <label :for="probePrivId" class="switch-inline">
              <input
                :id="probePrivId"
                v-model="meshAllowPrivate"
                type="checkbox"
                class="ui-switch"
                :disabled="!canRunMeshProbe || meshRunning"
              />
              <span>Allow RFC1918 Private LAN Targets</span>
            </label>

            <button
              type="button"
              class="btn btn-primary btn-sm"
              data-testid="mesh-probe-run-btn"
              :disabled="!canRunMeshProbe || meshRunning || meshSourceNodeIds.length === 0"
              @click="handleRunMeshProbe"
            >
              <span v-if="meshRunning" class="spinner" aria-hidden="true" />
              <BaseIcon v-else name="play" :size="13" />
              <span>{{ meshRunning ? 'Probing Fleet...' : 'Run Mesh Probe' }}</span>
            </button>
          </div>

          <div v-if="meshError" class="alert-banner" role="alert">
            <BaseIcon name="alert-circle" :size="15" />
            <span class="flex-1">{{ meshError }}</span>
          </div>

          <div v-if="meshResponse" class="table-scroll-wrapper" data-testid="mesh-probe-results">
            <table class="operational-table">
              <thead>
                <tr>
                  <th scope="col">Source Node</th>
                  <th scope="col">Kind</th>
                  <th scope="col">Target</th>
                  <th scope="col">Reachability</th>
                  <th scope="col" class="text-right">Latency</th>
                  <th scope="col">Details / Error</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="(r, idx) in meshResponse.results" :key="`${r.source_node_id}-${idx}`">
                  <td class="font-mono">{{ r.source_hostname || r.source_node_id.slice(0, 8) }}</td>
                  <td><span class="badge badge-neutral font-mono">{{ r.probe_kind.toUpperCase() }}</span></td>
                  <td class="font-mono">{{ r.port ? `${r.target}:${r.port}` : r.target }}</td>
                  <td>
                    <span class="badge" :class="r.ok ? 'badge-emerald' : 'badge-rose'">
                      {{ r.ok ? 'Reachable' : 'Failed' }}
                    </span>
                  </td>
                  <td class="text-right font-mono">
                    {{ r.result ? `${r.result.latency_ms} ms` : '--' }}
                  </td>
                  <td class="sub-cell font-mono">
                    <span v-if="r.error">{{ r.error }}</span>
                    <span v-else-if="r.result?.http_status">HTTP {{ r.result.http_status }}</span>
                    <span v-else-if="r.result?.tls_protocol">
                      {{ r.result.tls_protocol }} · {{ formatCertDaysRemaining(r.result.tls_days_remaining) }}
                    </span>
                    <span v-else-if="r.result?.resolved_ips?.length">
                      {{ r.result.resolved_ips.join(', ') }}
                    </span>
                    <span v-else>OK</span>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        <HostNetProbePanel
          v-if="selectedHost && canReadHosts"
          :host="selectedHost"
          :workspace-id="auth.workspaceId"
        />
      </section>

      <!-- TAB 4: FIREWALLS & SOCKETS -->
      <section v-else-if="activeTab === NET_TAB.FIREWALLS" class="section-stack" data-testid="net-firewalls-tab">
        <div class="table-scroll-wrapper">
          <table class="operational-table">
            <thead>
              <tr>
                <th scope="col">Host</th>
                <th scope="col">UFW</th>
                <th scope="col">Hardening Policy</th>
                <th scope="col">Discovered TCP Ports</th>
                <th scope="col" class="text-right">Listen / Established</th>
              </tr>
            </thead>
            <tbody>
              <tr v-if="!overview || overview.nodes.length === 0">
                <td colspan="5" class="empty-cell">No online nodes reported firewall or socket telemetry.</td>
              </tr>
              <tr v-for="n in overview?.nodes ?? []" :key="n.node_id">
                <td class="font-mono">
                  <div class="host-cell">
                    <StatusDot :status="statusDotTone(n.status)" />
                    <span>{{ n.hostname }}</span>
                  </div>
                </td>
                <td>
                  <span class="badge" :class="n.ufw_active ? 'badge-emerald' : 'badge-amber'">
                    {{ n.ufw_active ? 'Active' : 'Inactive' }}
                  </span>
                </td>
                <td>
                  <span
                    class="badge"
                    :class="n.hardening_policy_persisted ? 'badge-emerald' : 'badge-amber'"
                  >
                    {{ n.hardening_policy_persisted ? 'Persisted' : 'Unpersisted' }}
                  </span>
                </td>
                <td>
                  <div class="chip-row">
                    <span
                      v-for="p in n.listening_tcp_ports"
                      :key="p"
                      class="badge badge-neutral font-mono"
                    >
                      :{{ p }}
                    </span>
                    <span v-if="n.listening_tcp_ports.length === 0" class="sub-copy">--</span>
                  </div>
                </td>
                <td class="text-right font-mono">
                  {{ socketCountFor(n, 'listen') }} / {{ socketCountFor(n, 'established') }}
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <HostSocketSummaryCard v-if="selectedHost && canReadHosts" :host="selectedHost" />
        <HostFirewallPanel
          v-if="selectedHost && canReadSysops"
          :host="selectedHost"
          :is-admin="auth.isAdmin"
          :workspace-id="auth.workspaceId"
        />
      </section>
    </template>
  </main>
</template>

<style scoped>
.section-stack { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.win-select { width: auto; min-width: 130px; }
.host-focus-bar { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.focus-host-select { width: auto; min-width: 240px; }
.warning-banner {
  padding: 12px 14px; border-radius: var(--rounded-md);
  background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border);
  color: var(--color-status-warning); display: flex; flex-direction: column; gap: 6px; font-size: var(--text-caption);
}
.warning-head { display: inline-flex; align-items: center; gap: 6px; }
.warning-list { margin: 0; padding-left: 18px; color: var(--text-secondary); }
.probe-card { padding: 14px; display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.card-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
.section-title { font-size: var(--text-title-sm); font-weight: 600; color: var(--text-primary); margin: 0; }
.chip-row { display: inline-flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.source-nodes-block { display: flex; flex-direction: column; gap: 8px; }
.source-nodes-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.node-chips-grid { display: flex; flex-wrap: wrap; gap: 6px; }
.node-toggle-chip {
  display: inline-flex; align-items: center; gap: 6px; height: 30px; padding: 0 10px;
  border-radius: var(--rounded-full); border: 1px solid var(--border-interactive);
  background-color: var(--surface-1); color: var(--text-secondary); font-size: 12px; cursor: pointer;
}
.node-toggle-chip.is-selected {
  border-color: var(--border-pill-sky); background-color: var(--bg-pill-sky); color: var(--fg-pill-sky);
}
.probe-form-grid { display: grid; grid-template-columns: 140px minmax(0, 1fr) 140px; gap: 12px; }
.probe-footer { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.switch-inline { display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-caption); color: var(--text-secondary); cursor: pointer; }
.host-cell { display: inline-flex; align-items: center; gap: 8px; }
.vhost-title { font-weight: 600; color: var(--text-primary); }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.sub-cell { max-width: 280px; word-break: break-word; font-size: 11px; color: var(--text-secondary); }
.empty-cell { text-align: center; color: var(--text-muted); padding: 20px 12px; }
@media (max-width: 1023.98px) {
  .probe-form-grid { grid-template-columns: minmax(0, 1fr); }
}
@media (max-width: 767.98px) {
  .focus-host-select, .win-select { width: 100%; }
  .node-toggle-chip { min-height: 44px; }
}
</style>
