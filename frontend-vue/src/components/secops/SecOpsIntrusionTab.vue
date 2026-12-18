<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import {
  APPROVAL_UUID_REGEX,
  NODE_LEASE_CAPABILITY,
  computeCanonicalSha256Hex,
} from '@/api/approvals';
import { CAPABILITY, RESOURCE_KIND } from '@/api/iam';
import {
  ACTION_HOST_IP_BANLIST_MUTATE,
  DEFAULT_INTRUSION_WINDOW_SECS,
  HARDENING_CHAIN_IP_BANLIST,
  INTRUSION_WINDOW_OPTIONS,
  IP_BAN_ACTION,
  IP_BAN_TTL_PRESETS,
  MAX_IP_BAN_REASON_LEN,
  MAX_IP_BAN_TTL_SECS,
  MIN_IP_BAN_TTL_SECS,
  buildHostIpBanlistApprovalPayload,
  getHostIntrusionRadar,
  mutateHostIpBanlist,
  validateBanlistIpClient,
  type AuthIntrusionOffenderDto,
  type AuthIntrusionRadarSnapshot,
  type HostIpBanEntryDto,
  type SecOpsNodeSummaryDto,
} from '@/api/secops';
import AgentLeaseQuickBar from '@/components/common/AgentLeaseQuickBar.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import DurationUnitInput from '@/components/common/DurationUnitInput.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import KpiTelemetryRibbon, { type KpiRibbonItem } from '@/components/common/KpiTelemetryRibbon.vue';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import { formatRelativeTime, formatUtcTimestamp, isAbortError } from '@/utils/format';

const BAN_TTL_MODE = {
  TIMED: 'timed',
  PERMANENT: 'permanent',
} as const;
type BanTtlMode = (typeof BAN_TTL_MODE)[keyof typeof BAN_TTL_MODE];

const NODE_STATUS_VALUE = {
  ONLINE: 'online',
} as const;

const REQUIRED_BANLIST_CAPS = [NODE_LEASE_CAPABILITY.FIREWALL_AND_HARDENING] as const;

const props = defineProps<{
  nodes: SecOpsNodeSummaryDto[];
  initialNodeId?: string;
}>();

const emit = defineEmits<{
  'banlist-mutated': [];
}>();

const auth = useAuthStore();
const app = useAppStore();
const uid = useId();
const nodeSelectId = `intr-node-${uid}`;
const windowSelectId = `intr-win-${uid}`;
const banIpId = `intr-ip-${uid}`;
const banReasonId = `intr-reason-${uid}`;

const selectedNodeId = ref('');
const windowSecs = ref<number>(DEFAULT_INTRUSION_WINDOW_SECS);
const loading = ref(false);
const radar = ref<AuthIntrusionRadarSnapshot | null>(null);
const errorMessage = ref<string | null>(null);
const noticeMessage = ref<string | null>(null);

// Manual / Quick IP Ban Form
const banIpDraft = ref('');
const banTtlMode = ref<BanTtlMode>(BAN_TTL_MODE.TIMED);
const banTtlSecs = ref<number>(86_400);
const banReasonDraft = ref('');
const banApprovalId = ref('');
const banApprovalPayload = ref<Record<string, unknown> | null>(null);
const banApprovalSha256 = ref<string | null>(null);
const banComputing = ref(false);
const banSubmitting = ref(false);

// Active Ban Unban Confirm Flow
const pendingUnban = ref<HostIpBanEntryDto | null>(null);
const unbanApprovalId = ref('');
const unbanApprovalPayload = ref<Record<string, unknown> | null>(null);
const unbanApprovalSha256 = ref<string | null>(null);
const unbanComputing = ref(false);
const unbanSubmittingIp = ref<string | null>(null);

let loadCtrl: AbortController | null = null;
let mutateCtrl: AbortController | null = null;
let loadEpoch = 0;
let mutateSeq = 0;
let banHashSeq = 0;
let unbanHashSeq = 0;
let awaitingStepUp = false;

const selectedNode = computed<SecOpsNodeSummaryDto | null>(
  () => props.nodes.find((n) => n.node_id === selectedNodeId.value) ?? null,
);

const canMutateSelectedNode = computed<boolean>(() => {
  if (!selectedNodeId.value || !auth.isAdmin) return false;
  return auth.can(CAPABILITY.SYSOPS_WRITE, {
    resourceKind: RESOURCE_KIND.NODE,
    resourceId: selectedNodeId.value,
  });
});

const banIpError = computed<string | null>(() =>
  banIpDraft.value.trim() ? validateBanlistIpClient(banIpDraft.value) : null,
);

const effectiveBanTtl = computed<number | null>(() =>
  banTtlMode.value === BAN_TTL_MODE.PERMANENT
    ? null
    : Math.min(MAX_IP_BAN_TTL_SECS, Math.max(MIN_IP_BAN_TTL_SECS, Math.trunc(banTtlSecs.value))),
);

const canSubmitBan = computed<boolean>(() => {
  if (!canMutateSelectedNode.value || banSubmitting.value || unbanSubmittingIp.value || banComputing.value) {
    return false;
  }
  if (!banIpDraft.value.trim() || banIpError.value || !banApprovalPayload.value) return false;
  return auth.canBypassFourEyes || APPROVAL_UUID_REGEX.test(banApprovalId.value.trim());
});

const canConfirmUnban = computed<boolean>(() => {
  if (
    !canMutateSelectedNode.value ||
    !pendingUnban.value ||
    banSubmitting.value ||
    unbanSubmittingIp.value ||
    unbanComputing.value
  ) {
    return false;
  }
  if (!unbanApprovalPayload.value) return false;
  return auth.canBypassFourEyes || APPROVAL_UUID_REGEX.test(unbanApprovalId.value.trim());
});

const summaryItems = computed<KpiRibbonItem[]>(() => {
  const r = radar.value;
  return [
    {
      key: 'failed',
      label: 'Failed SSH/PAM',
      value: r ? r.failed_attempts_total.toLocaleString() : '--',
      tone: r && r.failed_attempts_total > 0 ? 'warning' : 'neutral',
      icon: 'shield-alert',
    },
    {
      key: 'accepted',
      label: 'Accepted Logins',
      value: r ? r.accepted_logins_total.toLocaleString() : '--',
      tone: 'neutral',
      icon: 'check-circle',
    },
    {
      key: 'offenders',
      label: 'Unique Offenders',
      value: r ? r.offenders.length : '--',
      tone: r && r.offenders.length > 0 ? 'danger' : 'success',
      icon: 'radar',
    },
    {
      key: 'active-bans',
      label: 'Active IP Bans',
      value: r ? r.active_bans.length : '--',
      tone: r && r.active_bans.length > 0 ? 'warning' : 'neutral',
      icon: 'lock',
    },
  ];
});

function abortAll(): void {
  loadEpoch += 1;
  mutateSeq += 1;
  loadCtrl?.abort();
  loadCtrl = null;
  mutateCtrl?.abort();
  mutateCtrl = null;
  loading.value = false;
  banSubmitting.value = false;
  unbanSubmittingIp.value = null;
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
}

function resetDrafts(): void {
  banIpDraft.value = '';
  banReasonDraft.value = '';
  banApprovalId.value = '';
  banApprovalPayload.value = null;
  banApprovalSha256.value = null;
  pendingUnban.value = null;
  unbanApprovalId.value = '';
  unbanApprovalPayload.value = null;
  unbanApprovalSha256.value = null;
}

async function recomputeBanApproval(): Promise<void> {
  const seq = ++banHashSeq;
  // LES-030: synchronously clear stale payload, digest, and ticket BEFORE awaiting WebCrypto SHA-256.
  banApprovalPayload.value = null;
  banApprovalSha256.value = null;
  banApprovalId.value = '';

  if (!selectedNodeId.value || !banIpDraft.value.trim() || banIpError.value) {
    banComputing.value = false;
    return;
  }

  let built: Record<string, unknown>;
  try {
    built = buildHostIpBanlistApprovalPayload({
      node_id: selectedNodeId.value,
      action: IP_BAN_ACTION.BAN,
      ip: banIpDraft.value,
      ttl_secs: effectiveBanTtl.value,
      reason: banReasonDraft.value,
    });
  } catch {
    banComputing.value = false;
    return;
  }

  banComputing.value = true;
  try {
    const sha = await computeCanonicalSha256Hex(built);
    if (seq !== banHashSeq) return;
    banApprovalPayload.value = built;
    banApprovalSha256.value = sha;
  } finally {
    if (seq === banHashSeq) banComputing.value = false;
  }
}

async function recomputeUnbanApproval(): Promise<void> {
  const seq = ++unbanHashSeq;
  // LES-030: synchronously clear stale payload, digest, and ticket BEFORE awaiting WebCrypto SHA-256.
  unbanApprovalPayload.value = null;
  unbanApprovalSha256.value = null;
  unbanApprovalId.value = '';

  const entry = pendingUnban.value;
  if (!selectedNodeId.value || !entry) {
    unbanComputing.value = false;
    return;
  }

  let built: Record<string, unknown>;
  try {
    built = buildHostIpBanlistApprovalPayload({
      node_id: selectedNodeId.value,
      action: IP_BAN_ACTION.UNBAN,
      ip: entry.ip,
      ttl_secs: null,
      reason: null,
    });
  } catch {
    unbanComputing.value = false;
    return;
  }

  unbanComputing.value = true;
  try {
    const sha = await computeCanonicalSha256Hex(built);
    if (seq !== unbanHashSeq) return;
    unbanApprovalPayload.value = built;
    unbanApprovalSha256.value = sha;
  } finally {
    if (seq === unbanHashSeq) unbanComputing.value = false;
  }
}

async function loadRadar(): Promise<void> {
  loadEpoch += 1;
  const myEpoch = loadEpoch;
  loadCtrl?.abort();
  loadCtrl = null;

  if (!selectedNodeId.value) {
    radar.value = null;
    loading.value = false;
    return;
  }

  const ctrl = new AbortController();
  loadCtrl = ctrl;
  loading.value = true;
  errorMessage.value = null;
  try {
    const res = await getHostIntrusionRadar(
      selectedNodeId.value,
      { window_secs: windowSecs.value },
      ctrl.signal,
    );
    if (myEpoch !== loadEpoch || ctrl.signal.aborted) return;
    radar.value = res.data;
  } catch (err) {
    if (isAbortError(err) || myEpoch !== loadEpoch) return;
    errorMessage.value =
      err instanceof Error ? err.message : 'Failed to inspect SSH/PAM intrusion radar.';
  } finally {
    if (myEpoch === loadEpoch) loading.value = false;
  }
}

function prefillQuarantineOffender(offender: AuthIntrusionOffenderDto): void {
  banIpDraft.value = offender.source_ip;
  banTtlMode.value = BAN_TTL_MODE.TIMED;
  banTtlSecs.value = 86_400;
  banReasonDraft.value = `SSH/PAM brute-force quarantine (${offender.failed_count} failed attempts)`;
  noticeMessage.value = `Prepared IP quarantine form for ${offender.source_ip}. Verify TTL and governance below.`;
}

async function handleSubmitBan(): Promise<void> {
  if (!canSubmitBan.value || !selectedNodeId.value || unbanSubmittingIp.value) return;
  const nodeId = selectedNodeId.value;
  mutateSeq += 1;
  const myMutateSeq = mutateSeq;
  const targetIp = banIpDraft.value.trim();
  banSubmitting.value = true;
  errorMessage.value = null;
  noticeMessage.value = null;
  mutateCtrl?.abort();
  const ctrl = new AbortController();
  mutateCtrl = ctrl;

  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await app.requestStepUp({
        actionSummary: `Quarantine IP ${targetIp} in ${HARDENING_CHAIN_IP_BANLIST}`,
        resourceId: nodeId,
        action: ACTION_HOST_IP_BANLIST_MUTATE,
        targetId: nodeId,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken || myMutateSeq !== mutateSeq) return;

    const res = await mutateHostIpBanlist(
      nodeId,
      {
        action: IP_BAN_ACTION.BAN,
        ip: targetIp,
        ttl_secs: effectiveBanTtl.value,
        reason: banReasonDraft.value.trim() || null,
      },
      {
        stepUpToken,
        approvalRequestId: banApprovalId.value.trim() || undefined,
        signal: ctrl.signal,
      },
    );
    if (myMutateSeq !== mutateSeq || ctrl.signal.aborted) return;
    if (radar.value && selectedNodeId.value === nodeId) {
      radar.value = {
        ...radar.value,
        active_bans: res.data.active_bans,
        offenders: radar.value.offenders.map((o) =>
          o.source_ip === res.data.ip ? { ...o, currently_banned: true } : o,
        ),
      };
    }
    noticeMessage.value = `Quarantined ${res.data.ip} (${res.data.chain_synced ? 'netfilter synced' : 'pending sync'}, ${res.data.persisted ? 'reboot-persistent' : 'ephemeral'}).`;
    banIpDraft.value = '';
    banReasonDraft.value = '';
    banApprovalId.value = '';
    emit('banlist-mutated');
  } catch (err) {
    if (isAbortError(err) || myMutateSeq !== mutateSeq) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to quarantine IP address.';
  } finally {
    if (mutateCtrl === ctrl) mutateCtrl = null;
    if (myMutateSeq === mutateSeq) banSubmitting.value = false;
  }
}

async function handleUnbanEntry(entry: HostIpBanEntryDto): Promise<void> {
  if (!canMutateSelectedNode.value || !selectedNodeId.value || banSubmitting.value || unbanSubmittingIp.value) {
    return;
  }

  if (!auth.canBypassFourEyes) {
    if (pendingUnban.value?.ip !== entry.ip) {
      pendingUnban.value = entry;
      errorMessage.value = null;
      return;
    }
    if (!canConfirmUnban.value) {
      errorMessage.value = 'Approved 4-Eyes ticket UUID is required before unbanning an IP.';
      return;
    }
  }

  const nodeId = selectedNodeId.value;
  mutateSeq += 1;
  const myMutateSeq = mutateSeq;
  unbanSubmittingIp.value = entry.ip;
  errorMessage.value = null;
  noticeMessage.value = null;
  mutateCtrl?.abort();
  const ctrl = new AbortController();
  mutateCtrl = ctrl;

  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await app.requestStepUp({
        actionSummary: `Unban IP ${entry.ip} from ${HARDENING_CHAIN_IP_BANLIST}`,
        resourceId: nodeId,
        action: ACTION_HOST_IP_BANLIST_MUTATE,
        targetId: nodeId,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken || myMutateSeq !== mutateSeq) return;

    const res = await mutateHostIpBanlist(
      nodeId,
      { action: IP_BAN_ACTION.UNBAN, ip: entry.ip },
      {
        stepUpToken,
        approvalRequestId: unbanApprovalId.value.trim() || undefined,
        signal: ctrl.signal,
      },
    );
    if (myMutateSeq !== mutateSeq || ctrl.signal.aborted) return;
    if (radar.value && selectedNodeId.value === nodeId) {
      radar.value = {
        ...radar.value,
        active_bans: res.data.active_bans,
        offenders: radar.value.offenders.map((o) =>
          o.source_ip === res.data.ip ? { ...o, currently_banned: false } : o,
        ),
      };
    }
    noticeMessage.value = `Unbanned ${res.data.ip} and synced ${HARDENING_CHAIN_IP_BANLIST}.`;
    pendingUnban.value = null;
    unbanApprovalId.value = '';
    emit('banlist-mutated');
  } catch (err) {
    if (isAbortError(err) || myMutateSeq !== mutateSeq) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to unban IP address.';
  } finally {
    if (mutateCtrl === ctrl) mutateCtrl = null;
    if (myMutateSeq === mutateSeq) unbanSubmittingIp.value = null;
  }
}

watch(
  [() => props.nodes, () => props.initialNodeId],
  ([nodes, initId]) => {
    if (initId && nodes.some((n) => n.node_id === initId)) {
      selectedNodeId.value = initId;
      return;
    }
    if (!nodes.some((n) => n.node_id === selectedNodeId.value)) {
      const online = nodes.find((n) => n.status === NODE_STATUS_VALUE.ONLINE);
      selectedNodeId.value = online?.node_id ?? nodes[0]?.node_id ?? '';
    }
  },
  { immediate: true },
);

watch(
  [selectedNodeId, windowSecs],
  () => {
    pendingUnban.value = null;
    void loadRadar();
  },
  { immediate: true },
);

watch(
  [selectedNodeId, banIpDraft, banTtlMode, banTtlSecs, banReasonDraft],
  () => {
    void recomputeBanApproval();
  },
  { immediate: true },
);

watch(
  [selectedNodeId, pendingUnban],
  () => {
    void recomputeUnbanApproval();
  },
  { immediate: true },
);

watch(
  () => auth.workspaceId,
  () => {
    abortAll();
    resetDrafts();
    radar.value = null;
  },
);

onUnmounted(() => {
  abortAll();
  resetDrafts();
});
</script>

<template>
  <section class="intrusion-stack" aria-label="Intrusion Radar and IP Quarantine">
    <div class="radar-toolbar">
      <div class="toolbar-controls">
        <label :for="nodeSelectId" class="sr-only">Target Host</label>
        <select
          :id="nodeSelectId"
          v-model="selectedNodeId"
          class="select select-sm host-select"
          data-testid="intrusion-node-select"
        >
          <option v-if="nodes.length === 0" value="">No hosts available</option>
          <option v-for="n in nodes" :key="n.node_id" :value="n.node_id">
            {{ n.hostname }} ({{ n.status }})
          </option>
        </select>

        <label :for="windowSelectId" class="sr-only">Lookback Window</label>
        <select
          :id="windowSelectId"
          v-model.number="windowSecs"
          class="select select-sm win-select"
          data-testid="intrusion-window-select"
        >
          <option v-for="opt in INTRUSION_WINDOW_OPTIONS" :key="opt.secs" :value="opt.secs">
            Last {{ opt.label }}
          </option>
        </select>
      </div>

      <button
        type="button"
        class="btn btn-secondary btn-sm"
        data-testid="intrusion-refresh-btn"
        :disabled="loading || !selectedNodeId"
        @click="loadRadar"
      >
        <span v-if="loading" class="spinner" aria-hidden="true" />
        <BaseIcon v-else name="refresh" :size="13" />
        <span>Refresh Radar</span>
      </button>
    </div>

    <KpiTelemetryRibbon :items="summaryItems" aria-label="Intrusion Radar Summary" />

    <AgentLeaseQuickBar
      v-if="selectedNodeId"
      :node-id="selectedNodeId"
      :hostname="selectedNode?.hostname ?? ''"
      :required-capabilities="REQUIRED_BANLIST_CAPS"
      compact
      test-id="secops-intrusion-lease-bar"
    />

    <div v-if="noticeMessage" class="notice-banner" role="status">
      <span>{{ noticeMessage }}</span>
      <button type="button" class="btn btn-ghost btn-xs" @click="noticeMessage = null">Dismiss</button>
    </div>

    <div v-if="errorMessage" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="15" />
      <span class="flex-1">{{ errorMessage }}</span>
    </div>

    <EmptyState
      v-if="!selectedNodeId"
      icon="radar"
      title="Select a managed host"
      description="Choose an online host to inspect live SSH/PAM authentication failures and manage reboot-persistent IP quarantine."
      compact
    />

    <template v-else>
      <div class="card section-card">
        <div class="card-head">
          <h2 class="section-title">SSH / PAM Brute-Force Offenders</h2>
          <span v-if="radar?.sources_scanned.length" class="sub-copy font-mono">
            Sources: {{ radar.sources_scanned.join(', ') }}
          </span>
        </div>

        <div class="table-scroll-wrapper" data-testid="intrusion-offenders-table">
          <table class="operational-table">
            <thead>
              <tr>
                <th scope="col">Source IP</th>
                <th scope="col" class="text-right">Failed Attempts</th>
                <th scope="col">Targeted Users (Redacted)</th>
                <th scope="col">Last Seen</th>
                <th scope="col">Status</th>
                <th v-if="canMutateSelectedNode" scope="col" class="text-right">Action</th>
              </tr>
            </thead>
            <tbody>
              <tr v-if="loading && !radar">
                <td :colspan="canMutateSelectedNode ? 6 : 5" class="empty-cell">Scanning host auth logs...</td>
              </tr>
              <tr v-else-if="!radar || radar.offenders.length === 0">
                <td :colspan="canMutateSelectedNode ? 6 : 5" class="empty-cell">
                  No failed SSH/PAM brute-force offenders in selected window.
                </td>
              </tr>
              <tr v-for="offender in radar?.offenders ?? []" :key="offender.source_ip">
                <td class="font-mono">{{ offender.source_ip }}</td>
                <td class="text-right font-mono">{{ offender.failed_count }}</td>
                <td class="font-mono sub-cell">
                  {{ offender.targeted_users_redacted.length > 0 ? offender.targeted_users_redacted.join(', ') : '--' }}
                </td>
                <td class="font-mono">{{ formatRelativeTime(offender.last_seen) }}</td>
                <td>
                  <span
                    class="badge"
                    :class="offender.currently_banned ? 'badge-rose' : 'badge-amber'"
                  >
                    {{ offender.currently_banned ? 'Quarantined' : 'Active Offender' }}
                  </span>
                </td>
                <td v-if="canMutateSelectedNode" class="text-right">
                  <button
                    type="button"
                    class="btn btn-danger btn-xs"
                    :disabled="offender.currently_banned"
                    :data-testid="`quarantine-offender-${offender.source_ip}`"
                    @click="prefillQuarantineOffender(offender)"
                  >
                    {{ offender.currently_banned ? 'Banned' : 'Quarantine IP' }}
                  </button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div v-if="canMutateSelectedNode" class="card section-card" data-testid="ip-ban-form">
        <div class="card-head">
          <h2 class="section-title">Quarantine IP ({{ HARDENING_CHAIN_IP_BANLIST }})</h2>
          <span class="sub-copy">Anti-lockout guard protects loopback, fleet nodes, and your operator IP.</span>
        </div>

        <div class="ban-form-grid">
          <div class="field-group is-full-width">
            <label :for="banIpId" class="field-label">IP Address (IPv4 or IPv6)</label>
            <input
              :id="banIpId"
              v-model="banIpDraft"
              type="text"
              class="input font-mono"
              placeholder="e.g. 203.0.113.42"
              :disabled="banSubmitting"
              :aria-invalid="Boolean(banIpError)"
              data-testid="ban-ip-input"
            />
            <span v-if="banIpError" class="field-err" role="alert">{{ banIpError }}</span>
          </div>

          <div class="field-group is-full-width">
            <label :for="banReasonId" class="field-label">Audit Reason (Optional)</label>
            <input
              :id="banReasonId"
              v-model="banReasonDraft"
              type="text"
              class="input"
              :maxlength="MAX_IP_BAN_REASON_LEN"
              placeholder="e.g. Repeated SSH credential stuffing"
              :disabled="banSubmitting"
              data-testid="ban-reason-input"
            />
          </div>
        </div>

        <div class="ttl-row">
          <div class="segmented-control" role="tablist" aria-label="Ban duration mode">
            <button
              type="button"
              role="tab"
              class="segmented-btn"
              :class="{ 'is-active': banTtlMode === BAN_TTL_MODE.TIMED }"
              :aria-selected="banTtlMode === BAN_TTL_MODE.TIMED"
              @click="banTtlMode = BAN_TTL_MODE.TIMED"
            >
              Timed TTL
            </button>
            <button
              type="button"
              role="tab"
              class="segmented-btn"
              :class="{ 'is-active': banTtlMode === BAN_TTL_MODE.PERMANENT }"
              :aria-selected="banTtlMode === BAN_TTL_MODE.PERMANENT"
              data-testid="ban-ttl-permanent-btn"
              @click="banTtlMode = BAN_TTL_MODE.PERMANENT"
            >
              Permanent
            </button>
          </div>

          <DurationUnitInput
            v-if="banTtlMode === BAN_TTL_MODE.TIMED"
            v-model="banTtlSecs"
            :min-secs="MIN_IP_BAN_TTL_SECS"
            :max-secs="MAX_IP_BAN_TTL_SECS"
            :presets="[...IP_BAN_TTL_PRESETS]"
            :disabled="banSubmitting"
            compact
            aria-label="Ban TTL duration"
            test-id="ban-ttl"
          />
        </div>

        <FourEyesApprovalBar
          v-model="banApprovalId"
          :action-kind="ACTION_HOST_IP_BANLIST_MUTATE"
          :target-id="selectedNodeId"
          :target-label="selectedNode?.hostname || selectedNodeId"
          :payload="banApprovalPayload"
          :payload-sha256="banApprovalSha256"
          mandatory
          :reason="banReasonDraft || `Quarantine IP ${banIpDraft.trim() || '(pending)'}`"
          input-test-id="ban-approval-input"
          :disabled="banSubmitting || banComputing"
        />

        <div class="form-footer">
          <button
            type="button"
            class="btn btn-danger btn-sm"
            data-testid="ban-submit-btn"
            :disabled="!canSubmitBan"
            @click="handleSubmitBan"
          >
            <span v-if="banSubmitting" class="spinner" aria-hidden="true" />
            <BaseIcon v-else name="lock" :size="13" />
            <span>{{ banSubmitting ? 'Quarantining...' : 'Quarantine IP' }}</span>
          </button>
        </div>
      </div>

      <div class="card section-card">
        <div class="card-head">
          <h2 class="section-title">Active {{ HARDENING_CHAIN_IP_BANLIST }} Entries</h2>
          <span class="badge badge-neutral font-mono">{{ radar?.active_bans.length ?? 0 }}</span>
        </div>

        <div v-if="pendingUnban && canMutateSelectedNode" class="unban-confirm-box">
          <div class="card-head">
            <strong>Confirm 4-Eyes Unban for {{ pendingUnban.ip }}</strong>
            <button
              type="button"
              class="btn btn-ghost btn-xs"
              @click="pendingUnban = null; unbanApprovalId = ''"
            >
              Cancel
            </button>
          </div>
          <FourEyesApprovalBar
            v-model="unbanApprovalId"
            :action-kind="ACTION_HOST_IP_BANLIST_MUTATE"
            :target-id="selectedNodeId"
            :target-label="selectedNode?.hostname || selectedNodeId"
            :payload="unbanApprovalPayload"
            :payload-sha256="unbanApprovalSha256"
            mandatory
            :reason="`Unban IP ${pendingUnban.ip}`"
            input-test-id="unban-approval-input"
            :disabled="unbanSubmittingIp !== null || unbanComputing"
          />
          <div class="form-footer">
            <button
              type="button"
              class="btn btn-primary btn-xs"
              data-testid="unban-confirm-btn"
              :disabled="!canConfirmUnban"
              @click="handleUnbanEntry(pendingUnban)"
            >
              Confirm Unban
            </button>
          </div>
        </div>

        <div class="table-scroll-wrapper" data-testid="active-ip-bans-table">
          <table class="operational-table">
            <thead>
              <tr>
                <th scope="col">IP Address</th>
                <th scope="col">Reason</th>
                <th scope="col">Banned At</th>
                <th scope="col">Expires</th>
                <th v-if="canMutateSelectedNode" scope="col" class="text-right">Action</th>
              </tr>
            </thead>
            <tbody>
              <tr v-if="!radar || radar.active_bans.length === 0">
                <td :colspan="canMutateSelectedNode ? 5 : 4" class="empty-cell">
                  No active IP bans on this host.
                </td>
              </tr>
              <tr v-for="ban in radar?.active_bans ?? []" :key="ban.ip">
                <td class="font-mono">{{ ban.ip }}</td>
                <td class="sub-cell">{{ ban.reason || '--' }}</td>
                <td class="font-mono">{{ formatUtcTimestamp(ban.created_at) }}</td>
                <td class="font-mono">
                  <span v-if="ban.expires_at">{{ formatRelativeTime(ban.expires_at) }}</span>
                  <span v-else class="badge badge-rose">Permanent</span>
                </td>
                <td v-if="canMutateSelectedNode" class="text-right">
                  <button
                    type="button"
                    class="btn btn-secondary btn-xs"
                    :disabled="unbanSubmittingIp === ban.ip"
                    :data-testid="`unban-ip-${ban.ip}`"
                    @click="handleUnbanEntry(ban)"
                  >
                    <span v-if="unbanSubmittingIp === ban.ip" class="spinner" aria-hidden="true" />
                    <span>Unban</span>
                  </button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </template>
  </section>
</template>

<style scoped>
.intrusion-stack { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.radar-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.toolbar-controls { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.host-select { width: auto; min-width: 220px; }
.win-select { width: auto; min-width: 120px; }
.section-card { padding: 14px; display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.card-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.section-title { font-size: var(--text-title-sm); font-weight: 600; color: var(--text-primary); margin: 0; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.sub-cell { max-width: 280px; word-break: break-word; font-size: 12px; color: var(--text-secondary); }
.ban-form-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.ttl-row { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
.form-footer { display: flex; justify-content: flex-end; gap: 8px; }
.field-err { font-size: 11px; color: var(--color-status-offline); }
.notice-banner {
  display: flex; align-items: center; justify-content: space-between; gap: 8px;
  padding: 10px 14px; border-radius: var(--rounded-md);
  background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle);
  font-size: var(--text-caption); color: var(--text-primary);
}
.unban-confirm-box {
  padding: 12px; border-radius: var(--rounded-md); display: flex; flex-direction: column; gap: 8px;
  background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border);
}
.empty-cell { text-align: center; color: var(--text-muted); padding: 18px 12px; }
@media (max-width: 1023.98px) {
  .ban-form-grid { grid-template-columns: minmax(0, 1fr); }
}
@media (max-width: 767.98px) {
  .host-select, .win-select { width: 100%; }
  .ttl-row .btn, .form-footer .btn { min-height: 44px; }
}
</style>
