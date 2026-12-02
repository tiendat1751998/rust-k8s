<script setup lang="ts">
import { computed } from 'vue';
import type { HostSummaryDto } from '@/api/hosts';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import StatusDot from '@/components/common/StatusDot.vue';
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
  drain: [host: HostSummaryDto];
  'rotate-token': [host: HostSummaryDto];
}>();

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
      <div class="detail-badges">
        <StatusDot :status="host.status" />
        <span class="badge font-mono" :class="runtimeBadgeClass(host.runtime_kind)">
          {{ runtimeLabel(host.runtime_kind) }}
        </span>
        <span class="badge badge-neutral font-mono">127.0.0.1:9100</span>
      </div>

      <dl class="kv-grid">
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

      <div class="meta-block">
        <h3 class="meta-label font-mono">NODE METADATA</h3>
        <pre class="meta-pre font-mono">{{ JSON.stringify(host.metadata ?? {}, null, 2) }}</pre>
      </div>
    </div>

    <template v-if="host" #footer>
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
.host-detail-stack { display: flex; flex-direction: column; gap: 14px; }
.detail-badges { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.kv-grid { margin: 0; display: flex; flex-direction: column; gap: 8px; }
.kv-row { display: flex; justify-content: space-between; gap: 12px; padding-bottom: 6px; border-bottom: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.kv-row dt { color: var(--text-muted); }
.kv-row dd { margin: 0; color: var(--text-primary); text-align: right; }
.meta-block { display: flex; flex-direction: column; gap: 6px; }
.meta-label { font-size: 11px; font-weight: 600; color: var(--text-muted); }
.meta-pre {
  margin: 0;
  padding: 10px;
  border-radius: var(--rounded-md);
  background-color: var(--bg-terminal);
  border: 1px solid var(--color-border-subtle);
  font-size: 11.5px;
  overflow-x: auto;
}
</style>
