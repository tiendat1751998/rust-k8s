<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import {
  ACTION_HOST_SECURITY_HARDENING,
  APPROVAL_UUID_REGEX,
  NODE_LEASE_CAPABILITY,
  buildHostSecurityHardeningApprovalPayload,
} from '@/api/approvals';
import {
  applyHostSecurityHardening,
  type HostSecurityHardeningReport,
  type HostSummaryDto,
} from '@/api/hosts';
import { CAPABILITY, RESOURCE_KIND } from '@/api/iam';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import AgentLeaseQuickBar from '@/components/common/AgentLeaseQuickBar.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';

const HARDENING_MODE = {
  DRY_RUN: 'dry_run',
  APPLY: 'apply',
} as const;

type HardeningMode = (typeof HARDENING_MODE)[keyof typeof HARDENING_MODE];

const STEP_STATUS = {
  APPLIED: 'applied',
  WOULD_APPLY: 'would_apply',
  OK: 'ok',
  ALREADY_SAFE: 'already_safe',
  SKIPPED: 'skipped',
  FAILED: 'failed',
} as const;

const props = defineProps<{
  host: HostSummaryDto;
  isAdmin: boolean;
  workspaceId?: string;
}>();

const auth = useAuthStore();
const app = useAppStore();

const mode = ref<HardeningMode>(HARDENING_MODE.DRY_RUN);
const closeDockerTcp2375 = ref(true);
const restrictRedis6379 = ref(true);
const ensureLanFirewall = ref(true);
const approvalId = ref('');

const submitting = ref(false);
const errorMsg = ref<string | null>(null);
const report = ref<HostSecurityHardeningReport | null>(null);

let opCtrl: AbortController | null = null;
let awaitingStepUp = false;

const canMutateHardening = computed(
  () =>
    props.isAdmin &&
    auth.isAdmin &&
    auth.can(CAPABILITY.SYSOPS_WRITE, {
      resourceKind: RESOURCE_KIND.NODE,
      resourceId: props.host.id,
      clusterId: props.host.cluster_id ?? null,
    }),
);

const isDryRun = computed(() => mode.value === HARDENING_MODE.DRY_RUN);

const anyActionEnabled = computed(
  () => closeDockerTcp2375.value || restrictRedis6379.value || ensureLanFirewall.value,
);

const approvalValid = computed(
  () => auth.canBypassFourEyes || APPROVAL_UUID_REGEX.test(approvalId.value.trim()),
);

const canExecuteHardening = computed(
  () => canMutateHardening.value && anyActionEnabled.value && approvalValid.value && !submitting.value,
);

const approvalPayload = computed<Record<string, unknown> | null>(() => {
  if (!anyActionEnabled.value) return null;
  try {
    return buildHostSecurityHardeningApprovalPayload({
      node_id: props.host.id,
      dry_run: isDryRun.value,
      close_docker_tcp_2375: closeDockerTcp2375.value,
      restrict_redis_6379_to_local_and_lan: restrictRedis6379.value,
      ensure_lan_safe_host_firewall: ensureLanFirewall.value,
    });
  } catch {
    return null;
  }
});

function stepStatusBadgeClass(status: string): string {
  const norm = status.trim().toLowerCase();
  if (norm === STEP_STATUS.APPLIED || norm === STEP_STATUS.OK || norm === STEP_STATUS.ALREADY_SAFE) {
    return 'badge-emerald';
  }
  if (norm === STEP_STATUS.WOULD_APPLY) return 'badge-sky';
  if (norm === STEP_STATUS.FAILED) return 'badge-rose';
  return 'badge-neutral';
}

function resetLocalState(): void {
  opCtrl?.abort();
  opCtrl = null;
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
  approvalId.value = '';
  errorMsg.value = null;
  report.value = null;
}

async function handleExecute(): Promise<void> {
  if (!canExecuteHardening.value) return;
  submitting.value = true;
  errorMsg.value = null;
  opCtrl?.abort();
  opCtrl = new AbortController();

  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await app.requestStepUp({
        actionSummary: isDryRun.value
          ? `Dry-Run Host Security Hardening (${props.host.hostname})`
          : `Apply Host Security Hardening (${props.host.hostname})`,
        resourceId: props.host.id,
        action: ACTION_HOST_SECURITY_HARDENING,
        targetId: props.host.id,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken) return;

    const res = await applyHostSecurityHardening(
      props.host.id,
      {
        dry_run: isDryRun.value,
        close_docker_tcp_2375: closeDockerTcp2375.value,
        restrict_redis_6379_to_local_and_lan: restrictRedis6379.value,
        ensure_lan_safe_host_firewall: ensureLanFirewall.value,
      },
      {
        stepUpToken,
        approvalRequestId: approvalId.value.trim() || undefined,
        signal: opCtrl.signal,
      },
    );
    report.value = res.data;
  } catch (err) {
    errorMsg.value =
      err instanceof Error ? err.message : 'Host security hardening request failed.';
  } finally {
    submitting.value = false;
  }
}

watch(
  [mode, closeDockerTcp2375, restrictRedis6379, ensureLanFirewall],
  () => {
    approvalId.value = '';
  },
);

watch(
  [() => props.host.id, () => auth.workspaceId],
  () => {
    resetLocalState();
  },
);

onUnmounted(() => {
  resetLocalState();
});
</script>

<template>
  <section class="hardening-panel" data-testid="host-security-hardening-panel">
    <div class="hardening-head">
      <div class="hardening-head-copy">
        <h3 class="hardening-title">
          <BaseIcon name="shield-check" :size="16" />
          <span>Zero-SSH Host Security Hardening</span>
        </h3>
        <p class="hardening-sub">
          Close unauthenticated Docker TCP (:2375), restrict exposed Redis (:6379) to loopback &amp;
          private LAN, and enforce a LAN-safe firewall without locking out SSH, K8s, or control-plane
          tunnels.
        </p>
      </div>
    </div>

    <AgentLeaseQuickBar
      :node-id="host.id"
      :hostname="host.hostname"
      :required-capabilities="[NODE_LEASE_CAPABILITY.FIREWALL_AND_HARDENING]"
      compact
    />

    <div class="hardening-controls-card">
      <div class="hardening-mode-bar" role="radiogroup" aria-label="Hardening execution mode">
        <button
          type="button"
          class="btn btn-sm"
          :class="isDryRun ? 'btn-primary' : 'btn-secondary'"
          data-testid="hardening-mode-dry-run"
          :disabled="submitting"
          @click="mode = HARDENING_MODE.DRY_RUN"
        >
          Dry-Run Audit (Read-Only Plan)
        </button>
        <button
          type="button"
          class="btn btn-sm"
          :class="!isDryRun ? 'btn-danger' : 'btn-secondary'"
          data-testid="hardening-mode-apply"
          :disabled="submitting"
          @click="mode = HARDENING_MODE.APPLY"
        >
          Apply Hardening Live
        </button>
      </div>

      <div class="hardening-checks">
        <label class="hardening-check-row">
          <input
            v-model="closeDockerTcp2375"
            type="checkbox"
            :disabled="submitting || !canMutateHardening"
            data-testid="hardening-toggle-docker-2375"
          />
          <div class="hardening-check-copy">
            <strong>Close Unauthenticated Docker TCP (:2375)</strong>
            <span>
              Removes exposed <code>tcp://0.0.0.0:2375</code> daemon listeners and binds Docker
              strictly to <code>unix:///var/run/docker.sock</code>.
            </span>
          </div>
          <span
            v-if="host.discovered_capabilities?.unauth_docker_tcp_2375"
            class="badge badge-rose"
          >
            Exposed
          </span>
        </label>

        <label class="hardening-check-row">
          <input
            v-model="restrictRedis6379"
            type="checkbox"
            :disabled="submitting || !canMutateHardening"
            data-testid="hardening-toggle-redis-6379"
          />
          <div class="hardening-check-copy">
            <strong>Restrict Redis (:6379) to Loopback &amp; Private LAN</strong>
            <span>
              Enforces protected-mode and blocks non-RFC1918 ingress to Redis port 6379 while
              keeping local and cluster LAN access operational.
            </span>
          </div>
          <span
            v-if="host.discovered_capabilities?.unprotected_redis_6379"
            class="badge badge-amber"
          >
            Exposed
          </span>
        </label>

        <label class="hardening-check-row">
          <input
            v-model="ensureLanFirewall"
            type="checkbox"
            :disabled="submitting || !canMutateHardening"
            data-testid="hardening-toggle-firewall"
          />
          <div class="hardening-check-copy">
            <strong>Enforce LAN-Safe Host Firewall</strong>
            <span>
              Enables default-deny public ingress while explicitly preserving SSH, kube-apiserver,
              kubelet, control-plane tunnels, and private LAN subnets.
            </span>
          </div>
        </label>
      </div>

      <FourEyesApprovalBar
        v-if="canMutateHardening"
        v-model="approvalId"
        :action-kind="ACTION_HOST_SECURITY_HARDENING"
        :target-id="host.id"
        :target-label="host.hostname"
        :payload="approvalPayload"
        :mandatory="true"
        :disabled="submitting"
      />

      <div v-if="!canMutateHardening" class="hardening-readonly-note" role="status">
        <BaseIcon name="lock" :size="14" />
        <span>Workspace Admin with <code>sysops:write</code> capability is required to run hardening.</span>
      </div>

      <div v-if="errorMsg" class="alert-banner" role="alert">
        <BaseIcon name="alert-circle" :size="14" />
        <span>{{ errorMsg }}</span>
      </div>

      <div class="hardening-actions">
        <button
          type="button"
          class="btn"
          :class="isDryRun ? 'btn-primary' : 'btn-danger'"
          data-testid="hardening-execute-btn"
          :disabled="!canExecuteHardening"
          @click="handleExecute"
        >
          <span v-if="submitting" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="shield-check" :size="14" />
          <span>
            {{
              submitting
                ? isDryRun
                  ? 'Auditing Node...'
                  : 'Applying Hardening...'
                : isDryRun
                  ? 'Run Dry-Run Audit'
                  : 'Apply Security Hardening'
            }}
          </span>
        </button>
      </div>
    </div>

    <div v-if="report" class="hardening-report" data-testid="hardening-report">
      <div class="hardening-report-head">
        <span class="badge" :class="report.dry_run ? 'badge-sky' : 'badge-emerald'">
          {{ report.dry_run ? 'Dry-Run Report' : 'Applied Live' }}
        </span>
        <div class="hardening-report-flags">
          <span class="badge" :class="report.docker_tcp_2375_closed ? 'badge-emerald' : 'badge-neutral'">
            Docker :2375 {{ report.docker_tcp_2375_closed ? 'Closed' : 'Unchanged' }}
          </span>
          <span class="badge" :class="report.redis_6379_restricted ? 'badge-emerald' : 'badge-neutral'">
            Redis :6379 {{ report.redis_6379_restricted ? 'Restricted' : 'Unchanged' }}
          </span>
          <span class="badge" :class="report.firewall_safe_active ? 'badge-emerald' : 'badge-neutral'">
            Firewall {{ report.firewall_safe_active ? 'LAN-Safe Active' : 'Unchanged' }}
          </span>
        </div>
      </div>

      <div v-if="report.preserved_ports.length > 0" class="hardening-preserved">
        <span class="hardening-preserved-label">Preserved Ports:</span>
        <span
          v-for="port in report.preserved_ports"
          :key="port"
          class="badge badge-neutral font-mono"
        >
          {{ port }}
        </span>
      </div>

      <div class="table-scroll-wrapper">
        <table class="operational-table">
          <thead>
            <tr>
              <th>Step</th>
              <th>Status</th>
              <th>Detail</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(step, idx) in report.steps" :key="`${step.step}-${idx}`">
              <td class="font-mono">{{ step.step }}</td>
              <td>
                <span class="badge" :class="stepStatusBadgeClass(step.status)">
                  {{ step.status }}
                </span>
              </td>
              <td>{{ step.detail }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </section>
</template>

<style scoped>
.hardening-panel {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.hardening-head-copy {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.hardening-title {
  margin: 0;
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: var(--text-body-md);
  font-weight: 600;
  color: var(--text-primary);
}

.hardening-sub {
  margin: 0;
  font-size: var(--text-caption);
  color: var(--text-secondary);
  line-height: 1.5;
}

.hardening-controls-card,
.hardening-report {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 14px;
  border-radius: var(--rounded-md);
  background-color: var(--surface-1);
  border: 1px solid var(--color-border-subtle);
}

.hardening-mode-bar {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.hardening-checks {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.hardening-check-row {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  padding: 10px 12px;
  border-radius: var(--rounded-sm);
  background-color: var(--surface-2);
  border: 1px solid var(--color-border-subtle);
  cursor: pointer;
}

.hardening-check-copy {
  display: flex;
  flex-direction: column;
  gap: 2px;
  flex: 1;
  min-width: 0;
}

.hardening-check-copy strong {
  font-size: var(--text-body-sm);
  color: var(--text-primary);
}

.hardening-check-copy span {
  font-size: var(--text-caption);
  color: var(--text-secondary);
  line-height: 1.45;
}

.hardening-readonly-note {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: var(--text-caption);
  color: var(--text-muted);
}

.hardening-actions {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
}

.hardening-report-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.hardening-report-flags,
.hardening-preserved {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.hardening-preserved-label {
  font-size: var(--text-caption);
  font-weight: 600;
  color: var(--text-secondary);
}
</style>
