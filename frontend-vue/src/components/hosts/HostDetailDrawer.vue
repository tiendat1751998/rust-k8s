<script setup lang="ts">
import { computed } from 'vue';
import type { HostSummaryDto } from '@/api/hosts';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import { DEFAULT_SYSTEMD_UNITS } from '@/api/k8sRescue';
import type { RescueEvidenceTab } from '@/components/hosts/K8sNodeRescueDrawer.vue';
import { formatRelativeTime, formatRttMs, runtimeBadgeClass, runtimeLabel } from '@/utils/format';

const props = defineProps<{
  open: boolean;
  host: HostSummaryDto | null;
  isAdmin: boolean;
  isOperatorOrHigher: boolean;
}>();

const emit = defineEmits<{
  close: [];
  'open-pty': [host: HostSummaryDto];
  'open-rescue': [
    host: HostSummaryDto,
    opts?: { tab?: RescueEvidenceTab; unit?: string; checkSystemd?: boolean },
  ];
  drain: [host: HostSummaryDto];
  'rotate-token': [host: HostSummaryDto];
}>();

function triggerRescue(opts?: {
  tab?: RescueEvidenceTab;
  unit?: string;
  checkSystemd?: boolean;
}): void {
  if (!props.host) return;
  emit('open-rescue', props.host, opts);
  emit('close');
}

const ptyDisabledReason = computed(() => {
  if (!props.host?.host_shell_enabled) {
    return 'Host PTY is disabled on node (AGENT_ENABLE_HOST_SHELL=false)';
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
    @close="emit('close')"
  >
    <div v-if="host" class="host-detail-stack">
      <section class="card detail-section-card">
        <div class="detail-badges">
          <StatusDot :status="host.status" />
          <span class="badge font-mono" :class="runtimeBadgeClass(host.runtime_kind)">
            {{ runtimeLabel(host.runtime_kind) }}
          </span>
          <span class="badge badge-neutral font-mono">127.0.0.1:9100</span>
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
          <dt>Host Shell (PTY)</dt>
          <dd class="font-mono">{{ host.host_shell_enabled ? 'Enabled (TOTP-gated)' : 'Disabled' }}</dd>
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
      </section>

      <div class="card detail-section-card diag-strip" aria-label="Quick Diagnostics & Systemd">
        <h3 class="meta-label diag-heading font-mono">Quick Diagnostics &amp; Systemd</h3>
        <div class="diag-actions">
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
        <h3 class="meta-label font-mono">NODE METADATA</h3>
        <pre class="meta-pre font-mono">{{ JSON.stringify(host.metadata ?? {}, null, 2) }}</pre>
      </div>
    </div>

    <template v-if="host" #footer>
      <router-link :to="{ path: '/logs', query: { node: host.id } }" class="btn btn-ghost btn-sm">
        Tail Logs
      </router-link>
      <button
        type="button"
        class="btn btn-secondary btn-sm"
        data-testid="drawer-rescue-btn"
        @click="triggerRescue()"
      >
        Rescue &amp; Diagnostics
      </button>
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
        :disabled="Boolean(ptyDisabledReason)"
        :title="ptyDisabledReason"
        @click="emit('open-pty', host)"
      >
        Open Host PTY
      </button>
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
.meta-block { display: flex; flex-direction: column; gap: 8px; }
.diag-strip { display: flex; flex-direction: column; gap: 8px; }
.diag-heading { text-transform: uppercase; }
.diag-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.meta-label { font-size: 11px; font-weight: 600; color: var(--text-muted); }
.meta-pre {
  margin: 0;
  padding: 12px;
  border-radius: var(--rounded-md);
  background-color: var(--bg-terminal);
  border: 1px solid var(--color-border-subtle);
  font-size: 12px;
  overflow-x: auto;
}
</style>
