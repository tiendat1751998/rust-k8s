<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import {
  computeCanonicalSha256Hex,
  createApproval,
  isFourEyesApprovalRequiredError,
  validateOptionalApprovalUuid,
  type ChangeRequestDto,
} from '@/api/approvals';
import {
  acceptDriftBaseline,
  buildDriftAcceptApprovalHelper,
  buildDriftAcceptApprovalPayload,
  parseDriftDiffEntries,
  type DriftBaselineDto,
} from '@/api/devsecops';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import {
  driftStatusLabel,
  driftStatusTone,
  driftTargetKindLabel,
  formatActorReference,
  formatRelativeTime,
  formatUtcTimestamp,
  truncateDigest,
} from '@/utils/format';

const props = withDefaults(
  defineProps<{
    open: boolean;
    baseline: DriftBaselineDto | null;
    isAdmin: boolean;
    requireFourEyes?: boolean;
    fourEyesPrompt?: boolean;
    initialError?: string | null;
  }>(),
  {
    requireFourEyes: false,
    fourEyesPrompt: false,
    initialError: null,
  },
);

const emit = defineEmits<{
  close: [];
  accepted: [updated: DriftBaselineDto];
}>();

const app = useAppStore();
const auth = useAuthStore();
const uid = useId();
const approvalInputId = `drift-apr-${uid}`;
const approvalErrId = `drift-apr-err-${uid}`;

const snapshotView = ref<'diff' | 'baseline' | 'observed'>('diff');
const approvalRequestId = ref('');
const fourEyesRequired = ref(false);
const helperExpanded = ref(false);
const helperSha256 = ref<string | null>(null);
const createdApproval = ref<ChangeRequestDto | null>(null);
const creatingApproval = ref(false);
const accepting = ref(false);
const errorMessage = ref<string | null>(null);
const copiedField = ref<'json' | 'sha' | 'apr' | null>(null);

let awaitingStepUp = false;
let copyTimer: ReturnType<typeof setTimeout> | null = null;

const diffEntries = computed(() =>
  props.baseline ? parseDriftDiffEntries(props.baseline.last_diff_json) : [],
);

const canAccept = computed(
  () =>
    Boolean(props.baseline?.last_observed_sha256) &&
    props.baseline?.drift_status !== 'in_sync',
);

const showFourEyesSection = computed(
  () =>
    props.isAdmin &&
    canAccept.value &&
    (props.requireFourEyes || props.fourEyesPrompt || fourEyesRequired.value || helperExpanded.value),
);

const approvalError = computed(() => validateOptionalApprovalUuid(approvalRequestId.value));

const approvalHelper = computed(() => {
  if (!props.baseline?.last_observed_sha256) return null;
  return buildDriftAcceptApprovalHelper(
    props.baseline.id,
    props.baseline.last_observed_sha256,
  );
});

const approvedByDisplay = computed(() =>
  formatActorReference(props.baseline?.approved_by, auth.user),
);

watch(
  () => approvalHelper.value?.canonical_json,
  async (jsonStr) => {
    if (!jsonStr) {
      helperSha256.value = null;
      return;
    }
    helperSha256.value = await computeCanonicalSha256Hex(
      JSON.parse(jsonStr) as Record<string, unknown>,
    );
  },
  { immediate: true },
);

function resetLocalState(): void {
  snapshotView.value = 'diff';
  approvalRequestId.value = '';
  fourEyesRequired.value = props.fourEyesPrompt;
  helperExpanded.value = props.fourEyesPrompt;
  createdApproval.value = null;
  errorMessage.value = props.initialError ?? null;
}

watch(
  [() => props.open, () => props.baseline?.id, () => props.fourEyesPrompt, () => props.initialError],
  ([isOpen]) => {
    if (isOpen) {
      resetLocalState();
    } else if (awaitingStepUp) {
      awaitingStepUp = false;
      app.cancelStepUp();
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  if (copyTimer) clearTimeout(copyTimer);
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
});

function formatDiffVal(val: unknown): string {
  if (val === null || val === undefined) return 'null';
  if (typeof val === 'string') return val;
  return JSON.stringify(val);
}

async function copyText(kind: 'json' | 'sha' | 'apr', value: string | null | undefined): Promise<void> {
  if (!value) return;
  try {
    await navigator.clipboard.writeText(value);
    copiedField.value = kind;
    if (copyTimer) clearTimeout(copyTimer);
    copyTimer = setTimeout(() => {
      copiedField.value = null;
    }, 2000);
  } catch {
    errorMessage.value = 'Clipboard copy unavailable in this browser context.';
  }
}

async function handleCreateApproval(): Promise<void> {
  if (!props.baseline?.last_observed_sha256 || creatingApproval.value) return;
  creatingApproval.value = true;
  errorMessage.value = null;
  try {
    const payload = buildDriftAcceptApprovalPayload(
      props.baseline.id,
      props.baseline.last_observed_sha256,
    );
    const res = await createApproval({
      action_kind: 'drift.accept_baseline',
      target_id: props.baseline.id,
      payload,
      reason: `Accept observed drift baseline for ${props.baseline.target_name}`,
    });
    createdApproval.value = res.data;
  } catch (err) {
    errorMessage.value =
      err instanceof Error ? err.message : 'Failed to queue 4-Eyes approval request.';
  } finally {
    creatingApproval.value = false;
  }
}

async function handleAcceptBaseline(): Promise<void> {
  if (
    !props.baseline?.last_observed_sha256 ||
    !props.isAdmin ||
    accepting.value ||
    approvalError.value
  ) {
    return;
  }
  const target = props.baseline;
  const observedSha = target.last_observed_sha256;
  if (!observedSha) return;

  accepting.value = true;
  errorMessage.value = null;
  const cleanApproval = approvalRequestId.value.trim() || undefined;

  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await app.requestStepUp({
        actionSummary: `Accept Drift Baseline (${target.target_name})`,
        resourceId: target.id,
        action: 'drift.accept_baseline',
        targetId: target.id,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken) {
      errorMessage.value = 'Step-up TOTP verification was cancelled.';
      return;
    }

    const res = await acceptDriftBaseline(
      target.id,
      { expected_observed_sha256: observedSha },
      stepUpToken,
      cleanApproval,
    );
    emit('accepted', res.data);
    emit('close');
  } catch (err) {
    if (isFourEyesApprovalRequiredError(err)) {
      fourEyesRequired.value = true;
      helperExpanded.value = true;
    }
    errorMessage.value =
      err instanceof Error ? err.message : 'Failed to accept drift baseline.';
  } finally {
    accepting.value = false;
  }
}
</script>

<template>
  <SlideOverDrawer
    :open="open"
    :title="baseline ? `Baseline Drift · ${baseline.target_name}` : 'Baseline Drift Diff'"
    :subtitle="baseline ? `${driftTargetKindLabel(baseline.target_kind)} · ${baseline.id.slice(0, 8)}` : undefined"
    width="min(680px, 100vw)"
    @close="emit('close')"
  >
    <div v-if="baseline" class="drift-drawer-stack">
      <div class="detail-badges">
        <StatusDot
          :status="baseline.drift_status"
          :variant="driftStatusTone(baseline.drift_status)"
          :label="driftStatusLabel(baseline.drift_status)"
        />
        <span class="badge badge-neutral font-mono">
          {{ driftTargetKindLabel(baseline.target_kind) }}
        </span>
        <span v-if="baseline.checked_at" class="sub-copy font-mono">
          Checked {{ formatRelativeTime(baseline.checked_at) }} ({{ formatUtcTimestamp(baseline.checked_at) }})
        </span>
      </div>

      <div v-if="errorMessage" class="alert-banner" role="alert">
        <BaseIcon name="alert-circle" :size="16" />
        <span class="err-copy">{{ errorMessage }}</span>
      </div>

      <div v-if="baseline.last_error" class="alert-banner" role="alert">
        <BaseIcon name="alert-circle" :size="16" />
        <span class="err-copy">{{ baseline.last_error }}</span>
      </div>

      <dl class="digest-card">
        <div class="digest-row">
          <dt>Approved Baseline SHA-256</dt>
          <dd class="font-mono digest-val">{{ baseline.baseline_sha256 }}</dd>
        </div>
        <div class="digest-row">
          <dt>Observed Snapshot SHA-256</dt>
          <dd class="font-mono digest-val">{{ baseline.last_observed_sha256 ?? '--' }}</dd>
        </div>
        <div class="digest-row">
          <dt>Approved By</dt>
          <dd>
            <span v-if="approvedByDisplay.isShortBadge" class="badge badge-neutral font-mono" :title="approvedByDisplay.title">
              {{ approvedByDisplay.text }}
            </span>
            <span v-else class="font-mono" :title="approvedByDisplay.title">{{ approvedByDisplay.text }}</span>
          </dd>
        </div>
      </dl>

      <div class="segmented-control view-tabs" role="group" aria-label="Drift Snapshot View">
        <button
          type="button"
          class="segmented-btn"
          :class="{ 'is-active': snapshotView === 'diff' }"
          @click="snapshotView = 'diff'"
        >
          Field Diffs ({{ diffEntries.length }})
        </button>
        <button
          type="button"
          class="segmented-btn"
          :class="{ 'is-active': snapshotView === 'baseline' }"
          @click="snapshotView = 'baseline'"
        >
          Approved JSON
        </button>
        <button
          type="button"
          class="segmented-btn"
          :class="{ 'is-active': snapshotView === 'observed' }"
          @click="snapshotView = 'observed'"
        >
          Observed JSON
        </button>
      </div>

      <div v-if="snapshotView === 'diff'" class="diff-section">
        <div v-if="diffEntries.length === 0" class="card calm-box">
          <StatusDot status="online" label="Observed state matches the approved baseline digest." />
        </div>
        <div v-else class="table-scroll-wrapper">
          <table class="operational-table diff-table">
            <thead>
              <tr>
                <th scope="col">Path</th>
                <th scope="col">Approved Baseline</th>
                <th scope="col">Observed</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="entry in diffEntries" :key="entry.path">
                <td class="font-mono diff-cell">{{ entry.path }}</td>
                <td class="font-mono diff-cell diff-expected">{{ formatDiffVal(entry.expected) }}</td>
                <td class="font-mono diff-cell diff-actual">{{ formatDiffVal(entry.actual) }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <pre v-else-if="snapshotView === 'baseline'" class="json-pre font-mono">{{
        JSON.stringify(baseline.baseline_json ?? {}, null, 2)
      }}</pre>

      <pre v-else class="json-pre font-mono">{{
        JSON.stringify(baseline.last_observed_json ?? {}, null, 2)
      }}</pre>

      <div v-if="isAdmin && canAccept" class="accept-gate">
        <div class="gate-header">
          <span class="sub-copy">
            Promoting observed drift to the approved baseline requires Step-Up TOTP (<code>drift.accept_baseline</code>) and SHA-256 TOCTOU pinning.
          </span>
          <button
            v-if="!showFourEyesSection"
            type="button"
            class="btn btn-ghost btn-xs"
            data-testid="drift-toggle-4eyes-btn"
            @click="helperExpanded = true"
          >
            4-Eyes Approval Options
          </button>
        </div>

        <div v-if="showFourEyesSection" class="card four-eyes-panel">
          <div class="warn-banner" role="status">
            <BaseIcon name="shield" :size="16" />
            <div class="gate-copy">
              <strong>4-Eyes Baseline Promotion Gate</strong>
              <p>
                Submit a change request for peer admin approval, or paste an approved <code>X-Approval-Request-Id</code> UUID below.
              </p>
            </div>
          </div>

          <div class="approval-actions-row">
            <button
              type="button"
              class="btn btn-secondary btn-xs"
              data-testid="drift-create-approval-btn"
              :disabled="creatingApproval"
              @click="handleCreateApproval"
            >
              <span v-if="creatingApproval" class="spinner" aria-hidden="true" />
              <span>{{ creatingApproval ? 'Submitting...' : 'Submit 4-Eyes Approval Request' }}</span>
            </button>
            <button
              v-if="approvalHelper"
              type="button"
              class="btn btn-ghost btn-xs"
              @click="copyText('json', approvalHelper.canonical_json)"
            >
              {{ copiedField === 'json' ? 'Copied JSON' : 'Copy Canonical JSON' }}
            </button>
            <button
              v-if="helperSha256"
              type="button"
              class="btn btn-ghost btn-xs"
              @click="copyText('sha', helperSha256)"
            >
              {{ copiedField === 'sha' ? 'Copied SHA' : `SHA ${truncateDigest(helperSha256, 10)}` }}
            </button>
          </div>

          <div v-if="createdApproval" class="created-apr-box" role="status">
            <span class="font-semibold">4-Eyes Request Queued ({{ createdApproval.status }})</span>
            <div class="apr-id-row">
              <code class="font-mono">{{ createdApproval.id }}</code>
              <button
                type="button"
                class="btn btn-secondary btn-xs"
                @click="copyText('apr', createdApproval.id)"
              >
                {{ copiedField === 'apr' ? 'Copied' : 'Copy ID' }}
              </button>
            </div>
            <span class="sub-copy">
              A second workspace admin must approve this request before baseline promotion can consume it.
            </span>
          </div>

          <div class="field-group">
            <label :for="approvalInputId" class="field-label">
              4-Eyes Approval Request ID (X-Approval-Request-Id)
            </label>
            <input
              :id="approvalInputId"
              v-model="approvalRequestId"
              data-testid="drift-approval-id-input"
              type="text"
              class="input input-sm font-mono"
              placeholder="01935a7b-4f10-7000-8000-000000000099"
              autocomplete="off"
              :disabled="accepting"
              :aria-invalid="Boolean(approvalError)"
              :aria-describedby="approvalError ? approvalErrId : undefined"
            />
            <span v-if="approvalError" :id="approvalErrId" class="field-err">{{ approvalError }}</span>
          </div>
        </div>
      </div>
    </div>

    <template v-if="baseline" #footer>
      <button type="button" class="btn btn-secondary btn-sm" :disabled="accepting" @click="emit('close')">
        Close
      </button>
      <button
        v-if="isAdmin && canAccept"
        type="button"
        class="btn btn-primary btn-sm"
        data-testid="drawer-accept-baseline-btn"
        :disabled="accepting || Boolean(approvalError)"
        @click="handleAcceptBaseline"
      >
        <span v-if="accepting" class="spinner" aria-hidden="true" />
        <span>{{ accepting ? 'Promoting...' : 'Accept Baseline' }}</span>
      </button>
    </template>
  </SlideOverDrawer>
</template>

<style scoped>
.drift-drawer-stack { display: flex; flex-direction: column; gap: 14px; min-width: 0; }
.detail-badges { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.err-copy { flex: 1; }
.sub-copy { font-size: 11px; color: var(--text-muted); overflow-wrap: anywhere; }
.digest-card {
  margin: 0;
  padding: 10px 12px;
  background-color: var(--surface-1);
  border: 1px solid var(--color-border-subtle);
  border-radius: var(--rounded-md);
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.digest-row { display: flex; flex-direction: column; gap: 2px; font-size: var(--text-caption); min-width: 0; }
.digest-row dt { color: var(--text-muted); font-size: 11px; }
.digest-row dd { margin: 0; color: var(--text-primary); }
.digest-val { font-size: 11.5px; overflow-wrap: anywhere; word-break: break-all; }
.view-tabs { width: fit-content; max-width: 100%; }
.diff-section { min-width: 0; }
.calm-box { padding: 12px; }
.diff-cell { overflow-wrap: anywhere; word-break: break-word; max-width: 240px; }
.diff-expected { color: var(--text-secondary); }
.diff-actual { color: var(--color-status-warning); }
.json-pre {
  margin: 0;
  padding: 12px;
  border-radius: var(--rounded-md);
  background-color: var(--bg-terminal);
  border: 1px solid var(--color-border-subtle);
  font-size: 11.5px;
  max-height: 360px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-word;
}
.accept-gate { display: flex; flex-direction: column; gap: 8px; }
.gate-header { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.four-eyes-panel { padding: 12px; display: flex; flex-direction: column; gap: 10px; }
.warn-banner {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  padding: 9px 11px;
  border-radius: var(--rounded-md);
  background-color: var(--color-status-warning-bg);
  border: 1px solid var(--color-status-warning-border);
  color: var(--color-status-warning);
  font-size: var(--text-caption);
}
.gate-copy p { margin-top: 3px; }
.approval-actions-row { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.created-apr-box {
  padding: 8px 10px;
  border-radius: var(--rounded-sm);
  background-color: var(--color-status-online-bg);
  border: 1px solid var(--color-border-subtle);
  display: flex;
  flex-direction: column;
  gap: 4px;
  font-size: var(--text-caption);
}
.apr-id-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.apr-id-row code { overflow-wrap: anywhere; }
.field-err { font-size: var(--text-caption); color: var(--color-status-offline); }
</style>
