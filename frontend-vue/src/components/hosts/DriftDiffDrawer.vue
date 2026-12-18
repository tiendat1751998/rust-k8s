<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import {
  isFourEyesApprovalRequiredError,
  validateOptionalApprovalUuid,
} from '@/api/approvals';
import {
  DRIFT_DIFF_CATEGORY,
  DRIFT_DIFF_SEVERITY,
  acceptDriftBaseline,
  buildDriftAcceptApprovalPayload,
  classifyDriftDiffPath,
  extractHidsBaselineSummary,
  parseDriftDiffEntries,
  type DriftBaselineDto,
} from '@/api/devsecops';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import {
  driftStatusLabel,
  driftStatusTone,
  driftTargetKindLabel,
  formatActorReference,
  formatRelativeTime,
  formatUtcTimestamp,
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

const snapshotView = ref<'diff' | 'baseline' | 'observed'>('diff');
const approvalRequestId = ref('');
const fourEyesRequired = ref(false);
const helperExpanded = ref(false);
const accepting = ref(false);
const errorMessage = ref<string | null>(null);

let awaitingStepUp = false;

const diffEntries = computed(() =>
  props.baseline ? parseDriftDiffEntries(props.baseline.last_diff_json) : [],
);

const classifiedDiffEntries = computed(() =>
  diffEntries.value.map((entry) => ({
    entry,
    meta: classifyDriftDiffPath(entry.path),
  })),
);

const hidsSummary = computed(() =>
  extractHidsBaselineSummary(
    props.baseline?.last_observed_json ?? props.baseline?.baseline_json,
  ),
);

const hasFimTamper = computed(() =>
  classifiedDiffEntries.value.some(
    (item) => item.meta.category === DRIFT_DIFF_CATEGORY.FIM_TAMPER,
  ),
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

const driftApprovalPayload = computed<Record<string, unknown> | null>(() => {
  if (!props.baseline?.last_observed_sha256) return null;
  return buildDriftAcceptApprovalPayload(
    props.baseline.id,
    props.baseline.last_observed_sha256,
  );
});

const approvedByDisplay = computed(() =>
  formatActorReference(props.baseline?.approved_by, auth.user),
);

function resetLocalState(): void {
  snapshotView.value = 'diff';
  approvalRequestId.value = '';
  fourEyesRequired.value = props.fourEyesPrompt;
  helperExpanded.value = props.fourEyesPrompt;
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

      <div v-if="hidsSummary.hasAny" class="hids-summary-strip font-mono" data-testid="drift-hids-chips">
        <span
          v-if="hidsSummary.fimFileCount !== null"
          class="badge"
          :class="hasFimTamper ? 'badge-rose' : 'badge-sky'"
        >
          FIM Files: {{ hidsSummary.fimFileCount }}
        </span>
        <span
          v-if="hidsSummary.wildcardListenerCount !== null"
          class="badge"
          :class="hidsSummary.wildcardListenerCount > 0 ? 'badge-rose' : 'badge-emerald'"
        >
          Wildcard Listeners: {{ hidsSummary.wildcardListenerCount }}
        </span>
        <span
          v-if="hidsSummary.privilegedContainerCount !== null"
          class="badge"
          :class="hidsSummary.privilegedContainerCount > 0 ? 'badge-rose' : 'badge-emerald'"
        >
          Privileged Containers: {{ hidsSummary.privilegedContainerCount }}
        </span>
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
                <th scope="col">Category</th>
                <th scope="col">Path</th>
                <th scope="col">Approved Baseline</th>
                <th scope="col">Observed</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="item in classifiedDiffEntries" :key="item.entry.path">
                <td>
                  <span
                    class="diff-category-pill font-mono"
                    :class="item.meta.severity === DRIFT_DIFF_SEVERITY.CRITICAL ? 'is-crit' : 'is-warn'"
                    :data-severity="item.meta.severity"
                    data-testid="drift-diff-category"
                  >
                    {{ item.meta.label }}
                  </span>
                </td>
                <td class="font-mono diff-cell">{{ item.entry.path }}</td>
                <td class="font-mono diff-cell diff-expected">{{ formatDiffVal(item.entry.expected) }}</td>
                <td
                  class="font-mono diff-cell"
                  :class="item.meta.severity === DRIFT_DIFF_SEVERITY.CRITICAL ? 'diff-actual-crit' : 'diff-actual'"
                >
                  {{ formatDiffVal(item.entry.actual) }}
                </td>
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

        <FourEyesApprovalBar
          v-if="showFourEyesSection"
          v-model="approvalRequestId"
          action-kind="drift.accept_baseline"
          :target-id="baseline.id"
          :target-label="baseline.target_name"
          :payload="driftApprovalPayload"
          :mandatory="requireFourEyes || fourEyesPrompt || fourEyesRequired"
          :reason="`Accept observed drift baseline for ${baseline.target_name}`"
          input-test-id="drift-approval-id-input"
          queue-btn-test-id="drift-create-approval-btn"
          toggle-helper-test-id="drift-toggle-helper"
          :disabled="accepting"
        />
      </div>
    </div>

    <template v-if="baseline" #footer>
      <button type="button" class="btn btn-secondary" :disabled="accepting" @click="emit('close')">
        Close
      </button>
      <button
        v-if="isAdmin && canAccept"
        type="button"
        class="btn btn-primary"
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
.drift-drawer-stack { display: flex; flex-direction: column; gap: 16px; min-width: 0; }
.detail-badges { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.hids-summary-strip { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.err-copy { flex: 1; }
.sub-copy { font-size: 11px; color: var(--text-muted); overflow-wrap: anywhere; }
.digest-card {
  margin: 0;
  padding: 12px;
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
.digest-val { font-size: 12px; overflow-wrap: anywhere; word-break: break-all; }
.view-tabs { width: fit-content; max-width: 100%; }
.diff-section { min-width: 0; }
.calm-box { padding: 12px; }
.diff-cell { overflow-wrap: anywhere; word-break: break-word; max-width: 240px; }
.diff-expected { color: var(--text-secondary); }
.diff-actual { color: var(--status-warn); }
.diff-actual-crit { color: var(--status-crit); font-weight: 600; }
.diff-category-pill {
  display: inline-flex;
  align-items: center;
  height: 24px;
  padding: 0 8px;
  border-radius: var(--rounded-full);
  border: 1px solid transparent;
  font-size: var(--text-tag-fluid);
  font-weight: 600;
  white-space: nowrap;
}
.diff-category-pill.is-crit {
  color: var(--status-crit);
  background-color: var(--bg-pill-rose);
  border-color: var(--border-pill-rose);
}
.diff-category-pill.is-warn {
  color: var(--status-warn);
  background-color: var(--bg-pill-amber);
  border-color: var(--border-pill-amber);
}
.json-pre {
  margin: 0;
  padding: 12px;
  border-radius: var(--rounded-md);
  background-color: var(--bg-terminal);
  border: 1px solid var(--color-border-subtle);
  font-size: 12px;
  max-height: 360px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-word;
}
.accept-gate { display: flex; flex-direction: column; gap: 8px; }
.gate-header { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
</style>
