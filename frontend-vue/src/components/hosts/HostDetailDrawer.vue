<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import { isFourEyesApprovalRequiredError } from '@/api/approvals';
import {
  approveHostShell,
  buildHostPtyApprovalPayload,
  buildHostShellApprovalPayload,
  type HostSummaryDto,
} from '@/api/hosts';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import { DEFAULT_SYSTEMD_UNITS } from '@/api/k8sRescue';
import type { RescueEvidenceTab } from '@/components/hosts/K8sNodeRescueDrawer.vue';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import { formatRelativeTime, formatRttMs, runtimeBadgeClass, runtimeLabel } from '@/utils/format';

const props = withDefaults(
  defineProps<{
    open: boolean;
    host: HostSummaryDto | null;
    isAdmin: boolean;
    isOperatorOrHigher: boolean;
    requireFourEyes?: boolean;
  }>(),
  { requireFourEyes: false },
);

const emit = defineEmits<{
  close: [];
  'open-pty': [host: HostSummaryDto, approvalRequestId?: string];
  'open-rescue': [
    host: HostSummaryDto,
    opts?: { tab?: RescueEvidenceTab; unit?: string; checkSystemd?: boolean },
  ];
  'open-telemetry': [host: HostSummaryDto];
  'open-systemd': [host: HostSummaryDto];
  'open-files': [host: HostSummaryDto];
  'open-sysops': [host: HostSummaryDto];
  'shell-updated': [approved: boolean];
  drain: [host: HostSummaryDto];
  'rotate-token': [host: HostSummaryDto];
}>();

const app = useAppStore();
const auth = useAuthStore();

const shellSubmitting = ref(false);
const shellError = ref<string | null>(null);
const shellNotice = ref<string | null>(null);
const shellApprovalId = ref('');
const shellFourEyesRequired = ref(false);
const ptyApprovalId = ref('');
let awaitingStepUp = false;

const agentShellEnabled = computed(() =>
  Boolean(props.host?.agent_shell_enabled ?? props.host?.host_shell_enabled),
);

const hostShellApproved = computed(() =>
  Boolean(props.host?.host_shell_approved ?? props.host?.host_shell_enabled),
);

const effectivePtyEnabled = computed(() =>
  Boolean(
    props.host?.host_shell_enabled ||
      (agentShellEnabled.value && (hostShellApproved.value || auth.canBypassFourEyes)),
  ),
);

const shellApprovalPayload = computed<Record<string, unknown> | null>(() => {
  if (!props.host) return null;
  return buildHostShellApprovalPayload(props.host.id, !hostShellApproved.value);
});

const ptyApprovalPayload = computed<Record<string, unknown> | null>(() => {
  if (!props.host) return null;
  return buildHostPtyApprovalPayload(props.host.id);
});

const showShellFourEyes = computed(
  () => props.isAdmin && (props.requireFourEyes || shellFourEyesRequired.value),
);

const showPtyFourEyes = computed(
  () => props.isAdmin && props.requireFourEyes && effectivePtyEnabled.value,
);

function resetLocalState(): void {
  shellError.value = null;
  shellNotice.value = null;
  shellApprovalId.value = '';
  shellFourEyesRequired.value = false;
  ptyApprovalId.value = '';
}

watch(
  [() => props.open, () => props.host?.id, () => auth.workspaceId],
  ([isOpen]) => {
    resetLocalState();
    if (!isOpen && awaitingStepUp) {
      awaitingStepUp = false;
      app.cancelStepUp();
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
});

function triggerRescue(opts?: {
  tab?: RescueEvidenceTab;
  unit?: string;
  checkSystemd?: boolean;
}): void {
  if (!props.host) return;
  emit('open-rescue', props.host, opts);
  emit('close');
}

function triggerTelemetry(): void {
  if (!props.host) return;
  emit('open-telemetry', props.host);
  emit('close');
}

function triggerSystemd(): void {
  if (!props.host) return;
  emit('open-systemd', props.host);
  emit('close');
}

function triggerFiles(): void {
  if (!props.host) return;
  emit('open-files', props.host);
  emit('close');
}

function triggerSysOps(): void {
  if (!props.host) return;
  emit('open-sysops', props.host);
  emit('close');
}

async function handleToggleShellApproval(): Promise<void> {
  if (!props.host || !props.isAdmin || shellSubmitting.value) return;
  const host = props.host;
  const nextApproved = !hostShellApproved.value;
  shellSubmitting.value = true;
  shellError.value = null;
  shellNotice.value = null;

  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await app.requestStepUp({
        actionSummary: `${nextApproved ? 'Approve' : 'Revoke'} Host Shell (${host.hostname})`,
        resourceId: host.id,
        action: 'host.shell_approval',
        targetId: host.id,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken) return;

    const cleanApproval = shellApprovalId.value.trim() || undefined;
    await approveHostShell(host.id, nextApproved, stepUpToken, cleanApproval);
    shellNotice.value = nextApproved
      ? `Approved Host Shell PTY access for ${host.hostname}.`
      : `Revoked Host Shell PTY access for ${host.hostname}.`;
    shellApprovalId.value = '';
    emit('shell-updated', nextApproved);
  } catch (err) {
    if (isFourEyesApprovalRequiredError(err)) {
      shellFourEyesRequired.value = true;
    }
    shellError.value = err instanceof Error ? err.message : 'Failed to update host shell approval.';
  } finally {
    shellSubmitting.value = false;
  }
}

function handleOpenPtyClick(): void {
  if (!props.host || ptyDisabledReason.value) return;
  emit('open-pty', props.host, ptyApprovalId.value.trim() || undefined);
}

const RUNTIME_KIND = {
  KUBERNETES: 'kubernetes',
  DOCKER_SWARM: 'docker_swarm',
  DOCKER: 'docker',
} as const;

const METADATA_IP_KEYS = ['lan_ip', 'ip', 'ip_address', 'host_ip', 'private_ip'] as const;
const CAPABILITY_META_KEYS = new Set([
  'docker_available',
  'swarm_active',
  'k8s_available',
  'kubernetes',
  'kubelet_available',
]);

function formatMetadataKey(raw: string): string {
  return raw
    .split(/[_\-.]+/)
    .filter(Boolean)
    .map((part) => {
      const lower = part.toLowerCase();
      if (lower === 'ip' || lower === 'lan' || lower === 'os' || lower === 'cpu' || lower === 'id') {
        return lower.toUpperCase();
      }
      if (lower === 'k8s') return 'K8s';
      return lower.charAt(0).toUpperCase() + lower.slice(1);
    })
    .join(' ');
}

const MAX_METADATA_VALUE_LEN = 140;

function truncateMetadataText(raw: string): string {
  return raw.length > MAX_METADATA_VALUE_LEN
    ? `${raw.slice(0, MAX_METADATA_VALUE_LEN - 1)}…`
    : raw;
}

function formatCompactValue(v: unknown): string {
  if (v === null || v === undefined) return '--';
  if (typeof v === 'boolean') return v ? 'Yes' : 'No';
  if (typeof v === 'string' || typeof v === 'number') return String(v);
  try {
    return JSON.stringify(v) ?? '--';
  } catch {
    return '[unserializable]';
  }
}

function formatMetadataValue(value: unknown): string {
  if (value === null || value === undefined) return '--';
  if (typeof value === 'boolean') return value ? 'Yes' : 'No';
  if (typeof value === 'string' || typeof value === 'number') {
    return truncateMetadataText(String(value));
  }
  if (Array.isArray(value)) {
    return truncateMetadataText(value.map((v) => formatCompactValue(v)).join(', '));
  }
  return truncateMetadataText(
    Object.entries(value as Record<string, unknown>)
      .map(([k, v]) => `${k}=${formatCompactValue(v)}`)
      .join(', '),
  );
}

const hostEndpointBadge = computed<{ label: string; cls: string }>(() => {
  const h = props.host;
  if (!h) return { label: '--', cls: 'badge-neutral' };
  const meta = h.metadata ?? {};
  for (const key of METADATA_IP_KEYS) {
    const val = meta[key];
    if (typeof val === 'string' && val.trim().length > 0) {
      return { label: val.trim(), cls: 'badge-neutral' };
    }
  }
  return h.tunnel_connected
    ? { label: 'Outbound WSS Tunnel', cls: 'badge-agent' }
    : { label: 'Tunnel Disconnected', cls: 'badge-neutral' };
});

const capabilityBadges = computed<Array<{ key: string; label: string; cls: string }>>(() => {
  const h = props.host;
  if (!h) return [];
  const meta = h.metadata ?? {};
  const rk = h.runtime_kind;
  const dockerOn =
    typeof meta.docker_available === 'boolean'
      ? meta.docker_available
      : rk === RUNTIME_KIND.DOCKER_SWARM || rk === RUNTIME_KIND.DOCKER;
  const swarmOn =
    typeof meta.swarm_active === 'boolean'
      ? meta.swarm_active
      : rk === RUNTIME_KIND.DOCKER_SWARM;
  const k8sOn =
    typeof meta.k8s_available === 'boolean'
      ? meta.k8s_available
      : typeof meta.kubernetes === 'boolean'
        ? meta.kubernetes
        : rk === RUNTIME_KIND.KUBERNETES || Boolean(h.cluster_id);
  return [
    { key: 'docker', label: dockerOn ? 'Docker: Available' : 'Docker: Unavailable', cls: dockerOn ? 'badge-docker' : 'badge-neutral' },
    { key: 'swarm', label: swarmOn ? 'Swarm: Active' : 'Swarm: Inactive', cls: swarmOn ? 'badge-sky' : 'badge-neutral' },
    { key: 'k8s', label: k8sOn ? 'K8s: Active' : 'K8s: None', cls: k8sOn ? 'badge-k8s' : 'badge-neutral' },
  ];
});

const structuredMetadataEntries = computed<Array<{ key: string; label: string; value: string }>>(() => {
  const h = props.host;
  if (!h || !h.metadata || typeof h.metadata !== 'object') return [];
  const out: Array<{ key: string; label: string; value: string }> = [];
  for (const [k, v] of Object.entries(h.metadata)) {
    if (CAPABILITY_META_KEYS.has(k)) continue;
    if (k === 'hostname' && v === h.hostname) continue;
    if (v === null || v === undefined || v === '') continue;
    out.push({ key: k, label: formatMetadataKey(k), value: formatMetadataValue(v) });
  }
  return out;
});

const ptyDisabledReason = computed(() => {
  if (!agentShellEnabled.value) {
    return 'Host PTY requires a signed host_pty capability lease on this node';
  }
  if (!effectivePtyEnabled.value) {
    return 'Host PTY requires Admin Approval — click Approve Host Shell above';
  }
  if (!props.isAdmin) {
    return 'Admin role required for Host PTY';
  }
  return undefined;
});
</script>

<template>
  <SlideOverDrawer
    :open="open"
    :title="host ? host.hostname : 'Host Details'"
    :subtitle="host ? `${runtimeLabel(host.runtime_kind)} · ${host.id.slice(0, 8)}` : undefined"
    width="min(580px, 100vw)"
    @close="emit('close')"
  >
    <div v-if="host" class="host-detail-stack">
      <section class="card detail-section-card">
        <div class="detail-badges">
          <StatusDot :status="host.status" />
          <span class="badge font-mono" :class="runtimeBadgeClass(host.runtime_kind)">
            {{ runtimeLabel(host.runtime_kind) }}
          </span>
          <span class="badge font-mono" :class="hostEndpointBadge.cls" data-testid="detail-endpoint-badge">
            {{ hostEndpointBadge.label }}
          </span>
        </div>

        <dl class="kv-grid">
        <div class="kv-row">
          <dt>Node ID</dt>
          <dd class="font-mono">
            <span class="inline-flex items-center gap-2">
              <span>{{ host.id }}</span>
              <CopyButton :value="host.id" size="xs" aria-label="Copy node ID" />
            </span>
          </dd>
        </div>
        <div class="kv-row">
          <dt>OS / Arch</dt>
          <dd class="font-mono">{{ host.os_arch ?? '--' }}</dd>
        </div>
        <div class="kv-row">
          <dt>Agent Version</dt>
          <dd class="font-mono">{{ host.agent_version ?? '--' }}</dd>
        </div>
        <div class="kv-row">
          <dt>Tunnel Connected</dt>
          <dd class="font-mono">{{ host.tunnel_connected ? 'Yes (Outbound WSS)' : 'No' }}</dd>
        </div>
        <div class="kv-row">
          <dt>Tunnel RTT</dt>
          <dd class="font-mono">{{ host.status === 'offline' ? '--' : formatRttMs(host.tunnel_rtt_ms) }}</dd>
        </div>
        <div class="kv-row">
          <dt>Dropped Logs Total</dt>
          <dd class="font-mono">{{ host.dropped_logs_total ?? '--' }}</dd>
        </div>
        <div class="kv-row">
          <dt>Agent Host Shell</dt>
          <dd class="font-mono">
            <span class="badge" :class="agentShellEnabled ? 'badge-agent' : 'badge-neutral'">
              {{ agentShellEnabled ? 'Enabled on node' : 'Disabled in agent env' }}
            </span>
          </dd>
        </div>
        <div class="kv-row">
          <dt>Admin Approval</dt>
          <dd class="shell-approval-dd font-mono">
            <span v-if="auth.canBypassFourEyes" class="badge badge-sky" data-testid="detail-shell-solo-badge">
              Solo DevOps (Direct)
            </span>
            <span v-else class="badge" :class="hostShellApproved ? 'badge-agent' : 'badge-amber'">
              {{ hostShellApproved ? 'Approved' : 'Not Approved' }}
            </span>
            <button
              v-if="isAdmin && !auth.canBypassFourEyes"
              type="button"
              class="btn btn-xs"
              :class="hostShellApproved ? 'btn-danger' : 'btn-primary'"
              data-testid="detail-toggle-shell-approval-btn"
              :disabled="shellSubmitting"
              @click="handleToggleShellApproval"
            >
              <span v-if="shellSubmitting" class="spinner" aria-hidden="true" />
              <span>{{ hostShellApproved ? 'Revoke Host Shell' : 'Approve Host Shell' }}</span>
            </button>
          </dd>
        </div>
        <div class="kv-row">
          <dt>File Manager</dt>
          <dd class="font-mono">
            <span
              class="badge"
              :class="host.file_manager_enabled ? 'badge-agent' : 'badge-neutral'"
              data-testid="detail-file-manager-badge"
            >
              {{ host.file_manager_enabled ? 'Enabled' : 'Disabled' }}
            </span>
          </dd>
        </div>
        <div class="kv-row">
          <dt>Script Runner</dt>
          <dd class="font-mono">
            <span
              class="badge"
              :class="host.script_runner_enabled ? 'badge-agent' : 'badge-neutral'"
              data-testid="detail-script-runner-badge"
            >
              {{ host.script_runner_enabled ? 'Enabled' : 'Disabled' }}
            </span>
          </dd>
        </div>
        <div class="kv-row">
          <dt>System Ops</dt>
          <dd class="font-mono">
            <span
              class="badge"
              :class="host.sysops_enabled ? 'badge-agent' : 'badge-neutral'"
              data-testid="detail-sysops-badge"
            >
              {{ host.sysops_enabled ? 'Enabled' : 'Disabled' }}
            </span>
          </dd>
        </div>
        <div class="kv-row">
          <dt>Last Heartbeat</dt>
          <dd class="font-mono">{{ formatRelativeTime(host.last_heartbeat_at) }}</dd>
        </div>
        <div class="kv-row">
          <dt>Last Checked</dt>
          <dd class="font-mono">{{ formatRelativeTime(host.checked_at) }}</dd>
        </div>
        </dl>

        <div v-if="shellNotice" class="notice-banner" role="status">{{ shellNotice }}</div>
        <div v-if="shellError" class="alert-banner" role="alert">
          <BaseIcon name="alert-circle" :size="15" />
          <span>{{ shellError }}</span>
        </div>

        <FourEyesApprovalBar
          v-if="showShellFourEyes"
          v-model="shellApprovalId"
          action-kind="host.shell_approval"
          :target-id="host.id"
          :target-label="host.hostname"
          :payload="shellApprovalPayload"
          :mandatory="requireFourEyes || shellFourEyesRequired"
          :reason="`${hostShellApproved ? 'Revoke' : 'Approve'} Host Shell on ${host.hostname}`"
          input-test-id="detail-shell-approval-id-input"
          queue-btn-test-id="detail-shell-queue-approval-btn"
          :disabled="shellSubmitting"
        />

        <FourEyesApprovalBar
          v-if="showPtyFourEyes"
          v-model="ptyApprovalId"
          action-kind="host.pty"
          :target-id="host.id"
          :target-label="host.hostname"
          :payload="ptyApprovalPayload"
          :mandatory="true"
          :reason="`Open Host PTY session on ${host.hostname}`"
          input-test-id="detail-pty-approval-id-input"
          queue-btn-test-id="detail-pty-queue-approval-btn"
        />
      </section>

      <div class="card detail-section-card diag-strip" aria-label="Quick Diagnostics & Systemd">
        <h3 class="meta-label diag-heading font-mono">Quick Diagnostics &amp; Systemd</h3>
        <div class="diag-actions">
          <button
            v-if="isAdmin"
            type="button"
            class="btn btn-secondary btn-xs"
            data-testid="detail-open-files-btn"
            @click="triggerFiles()"
          >
            <BaseIcon name="lucide:folder-open" :size="13" />
            <span>Files</span>
          </button>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            data-testid="detail-open-sysops-btn"
            @click="triggerSysOps()"
          >
            <BaseIcon name="wrench" :size="13" />
            <span>System Ops</span>
          </button>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            data-testid="detail-deep-telemetry-btn"
            @click="triggerTelemetry()"
          >
            <BaseIcon name="cpu" :size="13" />
            <span>Deep Telemetry</span>
          </button>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            data-testid="detail-systemd-manager-btn"
            @click="triggerSystemd()"
          >
            <BaseIcon name="lucide:sliders-horizontal" :size="13" />
            <span>Systemd Manager</span>
          </button>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            data-testid="detail-open-rescue-btn"
            @click="triggerRescue()"
          >
            <BaseIcon name="lucide:stethoscope" :size="13" />
            <span>Open Rescue Workbench</span>
          </button>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            data-testid="detail-kubelet-journal-btn"
            @click="triggerRescue({ tab: 'journald', unit: DEFAULT_SYSTEMD_UNITS[0] })"
          >
            <BaseIcon name="lucide:terminal" :size="13" />
            <span>kubelet Journal</span>
          </button>
          <button
            v-if="isOperatorOrHigher"
            type="button"
            class="btn btn-secondary btn-xs"
            data-testid="detail-systemd-status-btn"
            @click="triggerRescue({ checkSystemd: true })"
          >
            <BaseIcon name="lucide:activity" :size="13" />
            <span>Systemd Status</span>
          </button>
        </div>
      </div>

      <div class="card detail-section-card meta-block">
        <h3 class="meta-label font-mono">NODE CAPABILITIES &amp; METADATA</h3>
        <div class="cap-badges" data-testid="detail-capability-badges">
          <span
            v-for="cap in capabilityBadges"
            :key="cap.key"
            class="badge font-mono"
            :class="cap.cls"
          >
            {{ cap.label }}
          </span>
        </div>
        <dl v-if="structuredMetadataEntries.length > 0" class="kv-grid meta-kv-grid">
          <div v-for="item in structuredMetadataEntries" :key="item.key" class="kv-row">
            <dt>{{ item.label }}</dt>
            <dd class="font-mono">{{ item.value }}</dd>
          </div>
        </dl>
        <p v-else class="meta-empty">No additional host attributes reported.</p>
      </div>
    </div>

    <template v-if="host" #footer>
      <div class="drawer-footer-row">
        <router-link :to="{ path: '/logs', query: { node: host.id } }" class="btn btn-ghost btn-sm">
          Tail Logs
        </router-link>
        <button
          v-if="isAdmin"
          type="button"
          class="btn btn-secondary btn-sm"
          data-testid="drawer-rotate-token-btn"
          @click="emit('rotate-token', host)"
        >
          Rotate Token
        </button>
        <button
          v-if="isOperatorOrHigher"
          type="button"
          class="btn btn-secondary btn-sm"
          @click="emit('drain', host)"
        >
          Drain Node
        </button>
        <button
          type="button"
          class="btn btn-primary btn-sm"
          data-testid="drawer-open-pty-btn"
          :disabled="Boolean(ptyDisabledReason)"
          :title="ptyDisabledReason"
          @click="handleOpenPtyClick"
        >
          Open Host PTY
        </button>
      </div>
    </template>
  </SlideOverDrawer>
</template>

<style scoped>
.host-detail-stack { display: flex; flex-direction: column; gap: 16px; }
.detail-section-card {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 12px 16px;
  border-radius: var(--rounded-lg);
  background-color: var(--surface-2);
  box-shadow: var(--shadow-card-specular);
}
.detail-badges { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.kv-grid { margin: 0; display: flex; flex-direction: column; gap: 8px; }
.kv-row { display: flex; justify-content: space-between; gap: 12px; padding-bottom: 8px; border-bottom: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.kv-row:last-child { padding-bottom: 0; border-bottom: 0; }
.kv-row dt { color: var(--text-muted); }
.kv-row dd { margin: 0; color: var(--text-primary); text-align: right; }
.shell-approval-dd { display: inline-flex; align-items: center; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
.notice-banner { padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.meta-block { display: flex; flex-direction: column; gap: 8px; }
.diag-strip { display: flex; flex-direction: column; gap: 8px; }
.diag-heading { text-transform: uppercase; }
.diag-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.meta-label { font-size: 11px; font-weight: 600; color: var(--text-muted); }
.cap-badges { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.meta-kv-grid { padding-top: 4px; border-top: 1px solid var(--color-border-row); }
.meta-empty { margin: 0; font-size: var(--text-caption); color: var(--text-muted); }
.drawer-footer-row { display: flex; align-items: center; justify-content: flex-end; gap: 8px; width: 100%; flex-wrap: nowrap; }
@media (max-width: 639.98px) {
  .drawer-footer-row { flex-wrap: wrap; }
}
</style>
