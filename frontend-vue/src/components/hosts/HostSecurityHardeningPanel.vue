<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import {
  ACTION_HOST_SECURITY_HARDENING,
  APPROVAL_UUID_REGEX,
  NODE_LEASE_CAPABILITY,
  buildHostSecurityHardeningApprovalPayload,
  computeCanonicalSha256Hex,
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
  VERIFIED: 'verified',
  OK: 'ok',
  ALREADY_SAFE: 'already_safe',
  PLANNED: 'planned',
  WOULD_APPLY: 'would_apply',
  SKIPPED: 'skipped',
  SKIPPED_SANDBOX: 'skipped_sandbox',
  SKIPPED_UNSUPPORTED_KERNEL_MODULE: 'skipped_unsupported_kernel_module',
  NOT_NEEDED: 'not_needed',
  ERROR: 'error',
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
const lockDownInternalServices = ref(false);
const restrictK8sControlPorts = ref(false);
const throttleSshPort22 = ref(false);
const approvalId = ref('');
const approvalPayload = ref<Record<string, unknown> | null>(null);
const approvalPayloadSha256 = ref<string | null>(null);
const approvalComputing = ref(false);

const submitting = ref(false);
const errorMsg = ref<string | null>(null);
const report = ref<HostSecurityHardeningReport | null>(null);

let opCtrl: AbortController | null = null;
let awaitingStepUp = false;
let payloadSeq = 0;

const hostCaps = computed(() => props.host.discovered_capabilities ?? {});

const exposedInternalPorts = computed<number[]>(() => {
  const raw = hostCaps.value.unprotected_internal_service_ports;
  return Array.isArray(raw) ? raw.filter((p) => Number.isInteger(p) && p > 0) : [];
});

const exposedK8sPorts = computed<number[]>(() => {
  const raw = hostCaps.value.unprotected_k8s_control_ports;
  return Array.isArray(raw) ? raw.filter((p) => Number.isInteger(p) && p > 0) : [];
});

const hasTmp8765Exposure = computed(() => Boolean(hostCaps.value.exposed_tmp_http_8765));
const hasSsh22Unthrottled = computed(() => Boolean(hostCaps.value.ssh_port_22_unthrottled));
const isPolicyPersisted = computed(
  () =>
    Boolean(report.value && !report.value.dry_run && report.value.policy_persisted) ||
    Boolean(hostCaps.value.hardening_policy_persisted),
);

function formatPortList(ports: readonly number[]): string {
  return ports.map((p) => `:${p}`).join(', ');
}

function syncExposureDefaults(): void {
  const caps = props.host.discovered_capabilities;
  lockDownInternalServices.value = Boolean(
    caps?.exposed_tmp_http_8765 || (caps?.unprotected_internal_service_ports?.length ?? 0) > 0,
  );
  restrictK8sControlPorts.value = Boolean((caps?.unprotected_k8s_control_ports?.length ?? 0) > 0);
  throttleSshPort22.value = Boolean(caps?.ssh_port_22_unthrottled);
}

syncExposureDefaults();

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
  () =>
    closeDockerTcp2375.value ||
    restrictRedis6379.value ||
    ensureLanFirewall.value ||
    lockDownInternalServices.value ||
    restrictK8sControlPorts.value ||
    throttleSshPort22.value,
);

const approvalValid = computed(
  () =>
    auth.canBypassFourEyes ||
    (!approvalComputing.value &&
      Boolean(approvalPayload.value) &&
      APPROVAL_UUID_REGEX.test(approvalId.value.trim())),
);

const canExecuteHardening = computed(
  () => canMutateHardening.value && anyActionEnabled.value && approvalValid.value && !submitting.value,
);

async function recomputeApprovalPayload(): Promise<void> {
  const seq = ++payloadSeq;
  // LES-030: synchronously clear stale payload, digest, and ticket before awaiting WebCrypto SHA-256.
  approvalPayload.value = null;
  approvalPayloadSha256.value = null;
  approvalId.value = '';

  if (!anyActionEnabled.value) {
    approvalComputing.value = false;
    return;
  }

  let built: Record<string, unknown>;
  try {
    built = buildHostSecurityHardeningApprovalPayload({
      node_id: props.host.id,
      dry_run: isDryRun.value,
      close_docker_tcp_2375: closeDockerTcp2375.value,
      restrict_redis_6379_to_local_and_lan: restrictRedis6379.value,
      ensure_lan_safe_host_firewall: ensureLanFirewall.value,
      lock_down_exposed_internal_services: lockDownInternalServices.value,
      restrict_k8s_control_ports_to_lan: restrictK8sControlPorts.value,
      throttle_ssh_port_22_bruteforce: throttleSshPort22.value,
    });
  } catch {
    approvalComputing.value = false;
    return;
  }

  approvalComputing.value = true;
  const digest = await computeCanonicalSha256Hex(built);
  if (seq !== payloadSeq) {
    return;
  }
  approvalPayload.value = built;
  approvalPayloadSha256.value = digest;
  approvalComputing.value = false;
}

function stepStatusBadgeClass(status: string): string {
  const norm = status.trim().toLowerCase();
  if (
    norm === STEP_STATUS.APPLIED ||
    norm === STEP_STATUS.VERIFIED ||
    norm === STEP_STATUS.OK ||
    norm === STEP_STATUS.ALREADY_SAFE
  ) {
    return 'badge-emerald';
  }
  if (norm === STEP_STATUS.PLANNED || norm === STEP_STATUS.WOULD_APPLY) return 'badge-sky';
  if (norm === STEP_STATUS.SKIPPED_UNSUPPORTED_KERNEL_MODULE) return 'badge-amber';
  if (norm === STEP_STATUS.ERROR || norm === STEP_STATUS.FAILED) return 'badge-rose';
  if (
    norm === STEP_STATUS.SKIPPED ||
    norm === STEP_STATUS.SKIPPED_SANDBOX ||
    norm === STEP_STATUS.NOT_NEEDED
  ) {
    return 'badge-neutral';
  }
  return 'badge-neutral';
}

function reportPersistenceBadgeClass(rep: HostSecurityHardeningReport): string {
  if (rep.dry_run) return 'badge-sky';
  return rep.policy_persisted ? 'badge-emerald' : 'badge-rose';
}

function reportPersistenceLabel(rep: HostSecurityHardeningReport): string {
  if (rep.dry_run) return 'Dry-Run Preview';
  return rep.policy_persisted ? 'Persisted (0600)' : 'Not Persisted';
}

function resetLocalState(): void {
  payloadSeq += 1;
  opCtrl?.abort();
  opCtrl = null;
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
  approvalId.value = '';
  approvalPayload.value = null;
  approvalPayloadSha256.value = null;
  approvalComputing.value = false;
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
        lock_down_exposed_internal_services: lockDownInternalServices.value,
        restrict_k8s_control_ports_to_lan: restrictK8sControlPorts.value,
        throttle_ssh_port_22_bruteforce: throttleSshPort22.value,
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
  [
    () => props.host.id,
    mode,
    closeDockerTcp2375,
    restrictRedis6379,
    ensureLanFirewall,
    lockDownInternalServices,
    restrictK8sControlPorts,
    throttleSshPort22,
  ],
  () => {
    void recomputeApprovalPayload();
  },
  { immediate: true, flush: 'sync' },
);

watch(
  [() => props.host.id, () => auth.workspaceId],
  ([nextHostId], [prevHostId]) => {
    resetLocalState();
    if (nextHostId !== prevHostId) {
      syncExposureDefaults();
    }
    void recomputeApprovalPayload();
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
          Close unauthenticated Docker TCP (:2375), restrict Redis (:6379), internal ports, and K8s
          control-plane listeners to loopback/LAN, throttle SSH :22 brute-force, and persist rules
          across reboots.
        </p>
      </div>
    </div>

    <div class="hardening-posture-strip" data-testid="hardening-posture-strip">
      <span
        class="badge font-mono"
        :class="hasTmp8765Exposure ? 'badge-rose' : 'badge-emerald'"
        data-testid="hardening-posture-tmp-8765"
      >
        :8765 /tmp Leak: {{ hasTmp8765Exposure ? 'Exposed' : 'Clear' }}
      </span>
      <span
        class="badge font-mono"
        :class="exposedInternalPorts.length > 0 ? 'badge-rose' : 'badge-emerald'"
        data-testid="hardening-posture-internal-ports"
      >
        Internal Ports:
        {{ exposedInternalPorts.length > 0 ? formatPortList(exposedInternalPorts) : 'Protected' }}
      </span>
      <span
        class="badge font-mono"
        :class="exposedK8sPorts.length > 0 ? 'badge-amber' : 'badge-emerald'"
        data-testid="hardening-posture-k8s-ports"
      >
        K8s Control Plane:
        {{ exposedK8sPorts.length > 0 ? formatPortList(exposedK8sPorts) : '2379/2380/10250 LAN' }}
      </span>
      <span
        class="badge font-mono"
        :class="hasSsh22Unthrottled ? 'badge-amber' : 'badge-emerald'"
        data-testid="hardening-posture-ssh-22"
      >
        SSH :22 Guard: {{ hasSsh22Unthrottled ? 'Unthrottled' : 'Rate-Limited' }}
      </span>
      <span
        class="badge font-mono"
        :class="isPolicyPersisted ? 'badge-emerald' : 'badge-amber'"
        data-testid="hardening-posture-persistence"
      >
        Reboot Persistence: {{ isPolicyPersisted ? '0600 Policy Persisted' : 'Volatile' }}
      </span>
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
          <div class="hardening-check-copy">
            <strong>Close Unauthenticated Docker TCP (:2375)</strong>
            <span>
              Removes exposed <code>tcp://0.0.0.0:2375</code> daemon listeners and binds Docker
              strictly to <code>unix:///var/run/docker.sock</code>.
            </span>
          </div>
          <div class="hardening-check-ctrl">
            <span
              v-if="hostCaps.unauth_docker_tcp_2375"
              class="badge badge-rose"
            >
              Exposed
            </span>
            <input
              v-model="closeDockerTcp2375"
              type="checkbox"
              class="ui-switch"
              :disabled="submitting || !canMutateHardening"
              data-testid="hardening-toggle-docker-2375"
            />
          </div>
        </label>

        <label class="hardening-check-row">
          <div class="hardening-check-copy">
            <strong>Restrict Redis (:6379) to Loopback &amp; Private LAN</strong>
            <span>
              Enforces protected-mode and blocks non-RFC1918 ingress to Redis port 6379 while
              keeping local and cluster LAN access operational.
            </span>
          </div>
          <div class="hardening-check-ctrl">
            <span
              v-if="hostCaps.unprotected_redis_6379"
              class="badge badge-amber"
            >
              Exposed
            </span>
            <input
              v-model="restrictRedis6379"
              type="checkbox"
              class="ui-switch"
              :disabled="submitting || !canMutateHardening"
              data-testid="hardening-toggle-redis-6379"
            />
          </div>
        </label>

        <label class="hardening-check-row">
          <div class="hardening-check-copy">
            <strong>Enforce LAN-Safe Host Firewall</strong>
            <span>
              Enables default-deny public ingress while explicitly preserving SSH, kube-apiserver,
              kubelet, control-plane tunnels, and private LAN subnets.
            </span>
          </div>
          <div class="hardening-check-ctrl">
            <input
              v-model="ensureLanFirewall"
              type="checkbox"
              class="ui-switch"
              :disabled="submitting || !canMutateHardening"
              data-testid="hardening-toggle-firewall"
            />
          </div>
        </label>

        <label class="hardening-check-row">
          <div class="hardening-check-copy">
            <strong>Lock down exposed internal services &amp; :8765 loopback</strong>
            <span>
              Blocks non-loopback ingress to <code>:8765</code> and restricts detected internal
              services
              <template v-if="exposedInternalPorts.length > 0">
                (<code>{{ formatPortList(exposedInternalPorts) }}</code>)
              </template>
              to loopback and private LAN across IPv4/IPv6.
            </span>
          </div>
          <div class="hardening-check-ctrl">
            <span
              v-if="hasTmp8765Exposure || exposedInternalPorts.length > 0"
              class="badge badge-rose font-mono"
            >
              {{
                hasTmp8765Exposure && exposedInternalPorts.length > 0
                  ? `:8765 + ${exposedInternalPorts.length} ports`
                  : hasTmp8765Exposure
                    ? ':8765 Exposed'
                    : `${exposedInternalPorts.length} ports`
              }}
            </span>
            <input
              v-model="lockDownInternalServices"
              type="checkbox"
              class="ui-switch"
              :disabled="submitting || !canMutateHardening"
              data-testid="hardening-toggle-internal-services"
            />
          </div>
        </label>

        <label class="hardening-check-row">
          <div class="hardening-check-copy">
            <strong>Restrict K8s etcd &amp; kubelet ports to LAN</strong>
            <span>
              Restricts Kubernetes control-plane ports (<code>2379</code>, <code>2380</code>,
              <code>10250</code>) to loopback and private RFC1918 subnets without breaking pod CNI.
            </span>
          </div>
          <div class="hardening-check-ctrl">
            <span
              v-if="exposedK8sPorts.length > 0"
              class="badge badge-amber font-mono"
            >
              {{ formatPortList(exposedK8sPorts) }}
            </span>
            <input
              v-model="restrictK8sControlPorts"
              type="checkbox"
              class="ui-switch"
              :disabled="submitting || !canMutateHardening"
              data-testid="hardening-toggle-k8s-ports"
            />
          </div>
        </label>

        <label class="hardening-check-row">
          <div class="hardening-check-copy">
            <strong>Throttle SSH :22 brute-force (&gt;12/min)</strong>
            <span>
              Applies connection-rate throttling on SSH port 22 (&gt;12 new connections/min per
              source IP) while keeping established sessions untouched.
            </span>
          </div>
          <div class="hardening-check-ctrl">
            <span v-if="hasSsh22Unthrottled" class="badge badge-amber">Unthrottled</span>
            <input
              v-model="throttleSshPort22"
              type="checkbox"
              class="ui-switch"
              :disabled="submitting || !canMutateHardening"
              data-testid="hardening-toggle-ssh-22"
            />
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
        :payload-sha256="approvalPayloadSha256"
        :mandatory="true"
        :disabled="submitting || approvalComputing"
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
          <span
            v-if="report.internal_services_locked_down !== undefined"
            class="badge"
            :class="report.internal_services_locked_down ? 'badge-emerald' : 'badge-neutral'"
            data-testid="hardening-report-internal-services"
          >
            Internal &amp; :8765 {{ report.internal_services_locked_down ? 'Locked Down' : 'Unchanged' }}
          </span>
          <span
            v-if="report.k8s_control_ports_restricted !== undefined"
            class="badge"
            :class="report.k8s_control_ports_restricted ? 'badge-emerald' : 'badge-neutral'"
            data-testid="hardening-report-k8s-ports"
          >
            K8s Control {{ report.k8s_control_ports_restricted ? 'LAN-Restricted' : 'Unchanged' }}
          </span>
          <span
            v-if="report.ssh_port_22_throttled !== undefined"
            class="badge"
            :class="report.ssh_port_22_throttled ? 'badge-emerald' : 'badge-neutral'"
            data-testid="hardening-report-ssh-22"
          >
            SSH :22 {{ report.ssh_port_22_throttled ? 'Throttled' : 'Unchanged' }}
          </span>
          <span
            v-if="report.policy_persisted !== undefined"
            class="badge"
            :class="reportPersistenceBadgeClass(report)"
            data-testid="hardening-report-persisted"
          >
            {{ reportPersistenceLabel(report) }}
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

.hardening-posture-strip {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.hardening-controls-card,
.hardening-report {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 16px;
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
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  min-height: 44px;
  padding: 10px 12px;
  border-radius: var(--rounded-sm);
  background-color: var(--surface-2);
  border: 1px solid var(--color-border-subtle);
  cursor: pointer;
}

.hardening-check-ctrl {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  flex-shrink: 0;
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

@media (max-width: 767.98px) {
  .hardening-check-row {
    flex-direction: column;
    align-items: flex-start;
  }

  .hardening-check-ctrl {
    width: 100%;
    justify-content: space-between;
  }
}
</style>
