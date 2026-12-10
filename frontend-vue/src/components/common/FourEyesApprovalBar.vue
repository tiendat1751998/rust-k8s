<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import {
  APPROVAL_STATUS,
  approveApproval,
  canonicalJsonStringify,
  computeCanonicalSha256Hex,
  createApproval,
  formatApprovalActionLabel,
  listApprovals,
  validateOptionalApprovalUuid,
  type ChangeRequestDto,
} from '@/api/approvals';
import { useAuthStore } from '@/stores/authStore';
import { useAppStore } from '@/stores/appStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import { formatActorReference, formatRelativeTime, isAbortError, truncateDigest } from '@/utils/format';

const props = withDefaults(
  defineProps<{
    modelValue: string;
    actionKind: string;
    targetId: string;
    targetLabel?: string;
    payload?: Record<string, unknown> | null;
    payloadSha256?: string | null;
    mandatory?: boolean;
    reason?: string;
    inputTestId?: string;
    queueBtnTestId?: string;
    helperTestId?: string;
    toggleHelperTestId?: string;
    disabled?: boolean;
    allowSoloBypass?: boolean;
  }>(),
  {
    targetLabel: undefined,
    payload: null,
    payloadSha256: null,
    mandatory: false,
    reason: undefined,
    inputTestId: 'four-eyes-approval-id-input',
    queueBtnTestId: 'four-eyes-request-btn',
    helperTestId: undefined,
    toggleHelperTestId: undefined,
    disabled: false,
    allowSoloBypass: true,
  },
);

const emit = defineEmits<{ 'update:modelValue': [value: string] }>();

const auth = useAuthStore();
const app = useAppStore();
const uid = useId();
const inputId = `fe-id-${uid}`;
const errId = `fe-err-${uid}`;

const checking = ref(false);
const requesting = ref(false);
const approving = ref(false);
const localError = ref<string | null>(null);
const lookupError = ref<string | null>(null);
const approvedMatch = ref<ChangeRequestDto | null>(null);
const pendingMatch = ref<ChangeRequestDto | null>(null);
const payloadHashHex = ref<string | null>(null);
const helperOpen = ref(false);

let lookupController: AbortController | null = null;
let lookupEpoch = 0;

const SHA256_RE = /^[0-9a-f]{64}$/i;

const canonicalJson = computed(() =>
  props.payload ? canonicalJsonStringify(props.payload) : '',
);

const normalizedExplicitSha = computed(() => {
  const clean = props.payloadSha256?.trim().toLowerCase() ?? '';
  return SHA256_RE.test(clean) ? clean : null;
});

const canRequestPayload = computed(() =>
  Boolean(props.actionKind.trim() && props.targetId.trim() && (props.payload || normalizedExplicitSha.value)),
);

const soloBypassActive = computed(
  () => props.allowSoloBypass && auth.canBypassFourEyes,
);

const inputError = computed(() => validateOptionalApprovalUuid(props.modelValue));

const isSelfPending = computed(() => {
  if (!pendingMatch.value) return false;
  const reqBy = pendingMatch.value.requested_by;
  return Boolean(reqBy && auth.user?.id && reqBy === auth.user.id);
});

const canPeerApprove = computed(
  () => Boolean(pendingMatch.value && auth.isAdmin && !isSelfPending.value),
);

const activeTicketId = computed(
  () => approvedMatch.value?.id ?? pendingMatch.value?.id ?? (props.modelValue.trim() || null),
);

const approvedByText = computed(() =>
  formatActorReference(approvedMatch.value?.approved_by, auth.user).text,
);

const requestedByText = computed(() =>
  formatActorReference(pendingMatch.value?.requested_by, auth.user).text,
);

function isNotExpired(req: ChangeRequestDto): boolean {
  if (!req.expires_at) return true;
  const ms = Date.parse(req.expires_at);
  return Number.isNaN(ms) || ms > Date.now();
}

function matchesDigest(req: ChangeRequestDto, expectedSha: string | null): boolean {
  if (!expectedSha || !req.payload_sha256) return true;
  return req.payload_sha256.trim().toLowerCase() === expectedSha.toLowerCase();
}

async function refreshStatus(): Promise<void> {
  const action = props.actionKind.trim();
  const target = props.targetId.trim();
  lookupEpoch += 1;
  const myEpoch = lookupEpoch;
  lookupController?.abort();
  lookupController = null;

  if (
    soloBypassActive.value ||
    !action ||
    !target ||
    !auth.isAuthenticated ||
    !auth.isOperatorOrHigher
  ) {
    approvedMatch.value = null;
    pendingMatch.value = null;
    checking.value = false;
    return;
  }

  const ctrl = new AbortController();
  lookupController = ctrl;
  checking.value = true;
  localError.value = null;
  lookupError.value = null;

  try {
    const shaPromise = normalizedExplicitSha.value
      ? Promise.resolve(normalizedExplicitSha.value)
      : props.payload
        ? computeCanonicalSha256Hex(props.payload)
        : Promise.resolve(null);
    const [expectedSha, res] = await Promise.all([
      shaPromise,
      listApprovals({ action_kind: action, target_id: target, limit: 20 }, ctrl.signal),
    ]);
    if (myEpoch !== lookupEpoch || ctrl.signal.aborted) return;
    payloadHashHex.value = expectedSha;

    const items = Array.isArray(res.data) ? res.data : [];
    const matching = items.filter(
      (req) =>
        req.action_kind === action &&
        req.target_id === target &&
        isNotExpired(req) &&
        matchesDigest(req, expectedSha),
    );
    const approved = matching.find((req) => req.status === APPROVAL_STATUS.APPROVED) ?? null;
    const pending = matching.find((req) => req.status === APPROVAL_STATUS.PENDING) ?? null;
    approvedMatch.value = approved;
    pendingMatch.value = approved ? null : pending;
    if (approved && props.modelValue.trim() !== approved.id) {
      emit('update:modelValue', approved.id);
    }
  } catch (err) {
    if (isAbortError(err) || myEpoch !== lookupEpoch) return;
    approvedMatch.value = null;
    pendingMatch.value = null;
    lookupError.value = err instanceof Error ? err.message : 'Unable to check existing 4-Eyes approvals.';
  } finally {
    if (myEpoch === lookupEpoch) {
      checking.value = false;
    }
  }
}

async function handleRequestApproval(): Promise<void> {
  if (!canRequestPayload.value || requesting.value || approving.value || props.disabled) return;
  requesting.value = true;
  localError.value = null;
  try {
    const label = props.targetLabel?.trim() || props.targetId.trim();
    const res = await createApproval({
      action_kind: props.actionKind.trim(),
      target_id: props.targetId.trim(),
      ...(props.payload ? { payload: props.payload } : {}),
      ...(!props.payload && normalizedExplicitSha.value
        ? { payload_sha256: normalizedExplicitSha.value }
        : {}),
      reason: props.reason?.trim() || `${formatApprovalActionLabel(props.actionKind)} for ${label}`,
    });
    const created: ChangeRequestDto = {
      ...res.data,
      requested_by: res.data.requested_by || auth.user?.id || '',
      action_kind: res.data.action_kind || props.actionKind.trim(),
      target_id: res.data.target_id || props.targetId.trim(),
    };
    if (created.status === APPROVAL_STATUS.APPROVED) {
      approvedMatch.value = created;
      pendingMatch.value = null;
    } else {
      pendingMatch.value = created;
      approvedMatch.value = null;
    }
    emit('update:modelValue', created.id);
  } catch (err) {
    localError.value = err instanceof Error ? err.message : 'Failed to create 4-Eyes approval request.';
  } finally {
    requesting.value = false;
  }
}

async function handlePeerApprove(): Promise<void> {
  if (!pendingMatch.value || !canPeerApprove.value || approving.value || props.disabled) return;
  const targetReq = pendingMatch.value;
  approving.value = true;
  localError.value = null;
  try {
    const res = await approveApproval(targetReq.id);
    approvedMatch.value = { ...targetReq, ...res.data, status: APPROVAL_STATUS.APPROVED };
    pendingMatch.value = null;
    emit('update:modelValue', targetReq.id);
  } catch (err) {
    localError.value = err instanceof Error ? err.message : 'Failed to approve 4-Eyes request.';
  } finally {
    approving.value = false;
  }
}

function onManualInput(event: Event): void {
  const val = (event.target as HTMLInputElement | null)?.value ?? '';
  emit('update:modelValue', val);
}

watch(
  [
    () => props.actionKind,
    () => props.targetId,
    canonicalJson,
    normalizedExplicitSha,
    () => auth.workspaceId,
    soloBypassActive,
  ],
  () => {
    void refreshStatus();
  },
  { immediate: true },
);

onUnmounted(() => {
  lookupEpoch += 1;
  lookupController?.abort();
  lookupController = null;
});

defineExpose({ refreshStatus });
</script>

<template>
  <div class="fe-bar" data-testid="four-eyes-approval-bar">
    <div class="fe-head">
      <div class="fe-head-title">
        <BaseIcon name="shield" :size="14" />
        <span class="fe-label" data-testid="four-eyes-header-label">
          {{ soloBypassActive ? 'Solo DevOps (Single-Admin Direct)' : `4-Eyes Peer Governance${mandatory ? ' (Required)' : ''}` }}
        </span>
      </div>
      <div class="fe-head-actions">
        <button
          v-if="toggleHelperTestId && (canonicalJson || normalizedExplicitSha)"
          type="button"
          class="btn btn-ghost btn-xs"
          :data-testid="toggleHelperTestId"
          @click="helperOpen = !helperOpen"
        >
          {{ helperOpen ? 'Hide Payload' : 'Canonical Payload' }}
        </button>
        <button
          type="button"
          class="btn btn-ghost btn-xs"
          data-testid="four-eyes-open-inbox-btn"
          @click="app.openApprovalsInbox()"
        >
          Approvals Inbox
        </button>
      </div>
    </div>

    <div v-if="localError" class="alert-banner fe-err" role="alert">
      <BaseIcon name="alert-circle" :size="14" />
      <span>{{ localError }}</span>
    </div>

    <div v-if="soloBypassActive" class="fe-status fe-solo" role="status" data-testid="four-eyes-solo-banner">
      <div class="fe-status-copy">
        <span class="fe-status-title">
          <BaseIcon name="check-circle" :size="15" />
          <strong>Solo DevOps Mode (Audited)</strong>
        </span>
        <span class="fe-sub">
          Single-Admin direct execution active — no 2nd Admin ticket required. All actions remain hash-chain audited.
        </span>
      </div>
    </div>

    <template v-else>
      <div v-if="approvedMatch" class="fe-status fe-approved" role="status" data-testid="four-eyes-approved-banner">
        <div class="fe-status-copy">
          <span class="fe-status-title">
            <BaseIcon name="check-circle" :size="15" />
            <strong>4-Eyes Approved ✓ · Ready to Execute</strong>
          </span>
          <span class="fe-sub font-mono">
            Approved by {{ approvedByText }}
            <template v-if="approvedMatch.expires_at"> · expires {{ formatRelativeTime(approvedMatch.expires_at) }}</template>
          </span>
        </div>
        <button
          type="button"
          class="btn btn-ghost btn-xs"
          data-testid="four-eyes-refresh-btn"
          :disabled="checking || disabled"
          @click="refreshStatus"
        >
          Refresh
        </button>
      </div>

      <div v-else-if="pendingMatch" class="fe-status fe-pending" role="status" data-testid="four-eyes-pending-banner">
        <div class="fe-status-copy">
          <span class="fe-status-title">
            <BaseIcon name="alert-triangle" :size="15" />
            <strong>Pending 2nd Admin Approval</strong>
          </span>
          <span v-if="isSelfPending" class="fe-sub">
            Requested by you — another independent Admin must approve (via Approvals Inbox or Telegram).
          </span>
          <span v-else class="fe-sub font-mono">
            Requested by {{ requestedByText }}
            <template v-if="pendingMatch.expires_at"> · expires {{ formatRelativeTime(pendingMatch.expires_at) }}</template>
          </span>
        </div>
        <div class="fe-status-btns">
          <button
            v-if="canPeerApprove"
            type="button"
            class="btn btn-primary btn-xs"
            data-testid="four-eyes-approve-btn"
            :disabled="approving || disabled"
            @click="handlePeerApprove"
          >
            <span v-if="approving" class="spinner" aria-hidden="true" />
            <span>Approve Request</span>
          </button>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            data-testid="four-eyes-refresh-btn"
            :disabled="checking || approving || disabled"
            @click="refreshStatus"
          >
            <span v-if="checking" class="spinner" aria-hidden="true" />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      <div v-else class="approval-input-row fe-request-row">
        <button
          type="button"
          class="btn btn-secondary"
          :data-testid="queueBtnTestId"
          :disabled="requesting || disabled || !canRequestPayload"
          @click="handleRequestApproval"
        >
          <span v-if="requesting" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="shield" :size="14" />
          <span>{{ requesting ? 'Requesting...' : 'Request 4-Eyes Approval' }}</span>
        </button>
        <span class="fe-sub" :title="lookupError ?? undefined">
          {{ mandatory ? 'Requires independent 2nd Admin sign-off before execution.' : 'Optional unless workspace 4-Eyes policy is enforced.' }}
        </span>
      </div>
    </template>

    <div v-if="helperOpen && (canonicalJson || normalizedExplicitSha)" class="fe-helper-box" :data-testid="helperTestId">
      <div class="fe-helper-head">
        <span class="font-mono fe-sub">
          {{ actionKind }} · {{ targetLabel || targetId }}
          <template v-if="payloadHashHex"> · sha:{{ truncateDigest(payloadHashHex, 10) }}</template>
        </span>
        <CopyButton :value="canonicalJson || normalizedExplicitSha || ''" label="Copy Payload" size="xs" />
      </div>
      <pre class="fe-helper-pre font-mono">{{ canonicalJson || normalizedExplicitSha }}</pre>
    </div>

    <details v-if="!soloBypassActive" class="fe-advanced">
      <summary class="fe-summary">Advanced: Enter external/CLI ticket ID</summary>
      <div class="fe-advanced-body">
        <label :for="inputId" class="field-label">Approval Ticket ID (Optional Override)</label>
        <input
          :id="inputId"
          :value="modelValue"
          :data-testid="inputTestId"
          type="text"
          class="input font-mono"
          autocomplete="off"
          placeholder="Enter approved 4-Eyes ticket UUID"
          :disabled="disabled"
          :aria-invalid="Boolean(inputError)"
          :aria-describedby="inputError ? errId : undefined"
          @input="onManualInput"
        />
        <span v-if="inputError" :id="errId" class="fe-field-err" role="alert">{{ inputError }}</span>
        <div v-if="activeTicketId" class="fe-ticket-ref font-mono">
          <span>Active Ticket:</span>
          <code>{{ activeTicketId }}</code>
          <CopyButton :value="activeTicketId" size="xs" aria-label="Copy approval ticket ID" />
        </div>
        <div v-if="canonicalJson && !helperOpen" class="fe-canonical-inline">
          <div class="fe-helper-head">
            <span class="font-mono fe-sub">Canonical Payload</span>
            <CopyButton :value="canonicalJson" size="xs" label="Copy JSON" />
          </div>
          <pre class="fe-helper-pre font-mono">{{ canonicalJson }}</pre>
        </div>
      </div>
    </details>
  </div>
</template>

<style scoped>
.fe-bar {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 12px;
  border-radius: var(--rounded-md);
  background-color: var(--surface-1);
  border: 1px solid var(--color-border-subtle);
}
.fe-head,
.fe-head-title,
.fe-head-actions,
.fe-status-btns,
.fe-helper-head,
.fe-ticket-ref {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.fe-head,
.fe-helper-head { justify-content: space-between; }
.fe-label { font-size: var(--text-caption); font-weight: 600; color: var(--text-primary); }
.fe-err { padding: 8px 10px; font-size: var(--text-caption); }
.fe-status {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  padding: 10px 12px;
  border-radius: var(--rounded-md);
  border: 1px solid var(--color-border-subtle);
}
.fe-approved {
  background-color: var(--bg-pill-emerald);
  border-color: var(--border-pill-emerald);
  color: var(--fg-pill-emerald);
}
.fe-solo {
  background-color: var(--bg-pill-sky);
  border-color: var(--border-pill-sky);
  color: var(--fg-pill-sky);
}
.fe-pending {
  background-color: var(--color-status-warning-bg);
  border-color: var(--color-status-warning-border);
  color: var(--color-status-warning);
}
.fe-status-copy { display: flex; flex-direction: column; gap: 2px; min-width: 0; flex: 1; }
.fe-status-title { display: inline-flex; align-items: center; gap: 6px; font-size: var(--text-body-sm); }
.fe-sub { font-size: 11px; color: var(--text-secondary); overflow-wrap: anywhere; }
.fe-request-row { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.fe-helper-box,
.fe-canonical-inline { display: flex; flex-direction: column; gap: 6px; padding-top: 6px; border-top: 1px solid var(--color-border-subtle); }
.fe-helper-pre {
  margin: 0;
  padding: 8px 10px;
  border-radius: var(--rounded-sm);
  background-color: var(--bg-terminal);
  border: 1px solid var(--color-border-subtle);
  font-size: 11px;
  max-height: 140px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-all;
}
.fe-advanced { border-top: 1px solid var(--color-border-row); padding-top: 6px; }
.fe-summary { font-size: 11px; color: var(--text-muted); cursor: pointer; user-select: none; }
.fe-summary:hover { color: var(--text-primary); }
.fe-advanced-body { margin-top: 8px; display: flex; flex-direction: column; gap: 6px; }
.fe-field-err { font-size: 11px; color: var(--color-status-offline); }
.fe-ticket-ref { font-size: 11px; color: var(--text-muted); }
.fe-ticket-ref code { color: var(--text-primary); word-break: break-all; }
</style>
