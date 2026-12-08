<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import { computeCanonicalSha256Hex, validateOptionalApprovalUuid } from '@/api/approvals';
import {
  buildHelmRollbackApprovalHelper,
  buildHelmUninstallApprovalHelper,
  diffHelmRelease,
  getHelmRelease,
  normalizeClusterTargetId,
  rollbackHelmRelease,
  uninstallHelmRelease,
  type HelmReleaseDetailDto,
  type HelmReleaseSummaryDto,
  type HelmRevisionDiffDto,
} from '@/api/k8sExtended';
import { useAppStore } from '@/stores/appStore';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import {
  formatRelativeTime,
  helmStatusLabel,
  helmStatusTone,
  isAbortError,
  truncateDigest,
} from '@/utils/format';

const props = withDefaults(
  defineProps<{
    open: boolean;
    release: HelmReleaseSummaryDto | null;
    clusterId?: string;
    isAdmin: boolean;
    isOperatorOrHigher: boolean;
    requireFourEyes?: boolean;
  }>(),
  {
    clusterId: 'all',
    requireFourEyes: false,
  },
);

const emit = defineEmits<{
  close: [];
  mutated: [message: string];
}>();

type DrawerTab = 'overview' | 'values' | 'manifest' | 'revisions';

const app = useAppStore();
const uid = useId();
const rbTitleId = `helm-rb-title-${uid}`;
const rbAprId = `helm-rb-apr-${uid}`;
const unTitleId = `helm-un-title-${uid}`;
const unKeepId = `helm-un-keep-${uid}`;
const unAprId = `helm-un-apr-${uid}`;

const activeTab = ref<DrawerTab>('overview');
const loading = ref(false);
const errorMessage = ref<string | null>(null);
const detail = ref<HelmReleaseDetailDto | null>(null);

const diffingRev = ref<number | null>(null);
const diffResult = ref<HelmRevisionDiffDto | null>(null);
const diffError = ref<string | null>(null);

const rollbackTargetRev = ref<number | null>(null);
const rollbackApprovalId = ref('');
const rollbackSubmitting = ref(false);
const rollbackError = ref<string | null>(null);

const uninstallOpen = ref(false);
const uninstallKeepHistory = ref(false);
const uninstallApprovalId = ref('');
const uninstallSubmitting = ref(false);
const uninstallError = ref<string | null>(null);

const helperExpanded = ref(false);
const helperSha256 = ref<string | null>(null);
const copiedField = ref<'json' | 'sha' | null>(null);

let detailAbort: AbortController | null = null;
let diffAbort: AbortController | null = null;
let loadEpoch = 0;
let awaitingStepUp = false;
let copyTimer: ReturnType<typeof setTimeout> | null = null;

const cleanClusterId = computed(() =>
  props.clusterId && props.clusterId !== 'all' ? props.clusterId : undefined,
);

const rollbackApprovalError = computed(() =>
  validateOptionalApprovalUuid(rollbackApprovalId.value),
);
const uninstallApprovalError = computed(() =>
  validateOptionalApprovalUuid(uninstallApprovalId.value),
);

const rollbackHelper = computed(() => {
  if (!props.release || rollbackTargetRev.value === null) return null;
  return buildHelmRollbackApprovalHelper({
    cluster_id: cleanClusterId.value ?? null,
    namespace: props.release.namespace,
    name: props.release.name,
    target_revision: rollbackTargetRev.value,
  });
});

const uninstallHelper = computed(() => {
  if (!props.release || !uninstallOpen.value) return null;
  return buildHelmUninstallApprovalHelper({
    cluster_id: cleanClusterId.value ?? null,
    namespace: props.release.namespace,
    name: props.release.name,
    keep_history: uninstallKeepHistory.value,
  });
});

const activeHelper = computed(() => rollbackHelper.value ?? uninstallHelper.value);

watch(
  () => activeHelper.value?.canonical_json,
  async (jsonStr) => {
    if (!jsonStr) {
      helperSha256.value = null;
      return;
    }
    helperSha256.value = await computeCanonicalSha256Hex(JSON.parse(jsonStr) as Record<string, unknown>);
  },
);

async function loadReleaseDetail(): Promise<void> {
  if (!props.open || !props.release) return;
  detailAbort?.abort();
  const reqCtrl = new AbortController();
  detailAbort = reqCtrl;
  const epoch = ++loadEpoch;
  loading.value = true;
  errorMessage.value = null;
  try {
    const res = await getHelmRelease(
      props.release.namespace,
      props.release.name,
      cleanClusterId.value,
      reqCtrl.signal,
    );
    if (epoch !== loadEpoch || reqCtrl.signal.aborted) return;
    detail.value = res.data;
  } catch (err) {
    if (isAbortError(err) || reqCtrl.signal.aborted || epoch !== loadEpoch) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to inspect Helm release.';
  } finally {
    if (epoch === loadEpoch) {
      loading.value = false;
    }
  }
}

function closeSubModals(): void {
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
  rollbackTargetRev.value = null;
  rollbackApprovalId.value = '';
  rollbackError.value = null;
  uninstallOpen.value = false;
  uninstallKeepHistory.value = false;
  uninstallApprovalId.value = '';
  uninstallError.value = null;
  helperExpanded.value = false;
}

watch(
  [() => props.open, () => props.release?.namespace, () => props.release?.name, () => props.clusterId],
  ([isOpen]) => {
    diffAbort?.abort();
    diffResult.value = null;
    diffError.value = null;
    closeSubModals();
    if (isOpen && props.release) {
      activeTab.value = 'overview';
      detail.value = null;
      void loadReleaseDetail();
    } else {
      loadEpoch += 1;
      detailAbort?.abort();
      detail.value = null;
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  loadEpoch += 1;
  detailAbort?.abort();
  diffAbort?.abort();
  if (copyTimer) clearTimeout(copyTimer);
  closeSubModals();
});

async function compareDiff(revision: number): Promise<void> {
  if (!props.release || diffingRev.value !== null) return;
  diffAbort?.abort();
  const reqCtrl = new AbortController();
  diffAbort = reqCtrl;
  diffingRev.value = revision;
  diffError.value = null;
  try {
    const res = await diffHelmRelease(
      props.release.namespace,
      props.release.name,
      revision,
      cleanClusterId.value,
      reqCtrl.signal,
    );
    if (reqCtrl.signal.aborted) return;
    diffResult.value = res.data;
  } catch (err) {
    if (isAbortError(err) || reqCtrl.signal.aborted) return;
    diffError.value = err instanceof Error ? err.message : 'Failed to diff Helm revisions.';
  } finally {
    if (diffAbort === reqCtrl) {
      diffingRev.value = null;
    }
  }
}

function openRollbackModal(revision: number): void {
  uninstallOpen.value = false;
  rollbackTargetRev.value = revision;
  rollbackApprovalId.value = '';
  rollbackError.value = null;
  helperExpanded.value = false;
}

function openUninstallModal(): void {
  rollbackTargetRev.value = null;
  uninstallOpen.value = true;
  uninstallKeepHistory.value = false;
  uninstallApprovalId.value = '';
  uninstallError.value = null;
  helperExpanded.value = false;
}

async function copyHelperText(field: 'json' | 'sha', text: string | null | undefined): Promise<void> {
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    copiedField.value = field;
    if (copyTimer) clearTimeout(copyTimer);
    copyTimer = setTimeout(() => {
      copiedField.value = null;
    }, 2000);
  } catch {
    errorMessage.value = 'Clipboard copy unavailable in this browser context.';
  }
}

async function submitRollback(): Promise<void> {
  if (!props.release || rollbackTargetRev.value === null || rollbackSubmitting.value || rollbackApprovalError.value) {
    return;
  }
  const targetRev = rollbackTargetRev.value;
  const rel = props.release;
  const targetId = `${normalizeClusterTargetId(cleanClusterId.value)}:${rel.namespace}:${rel.name}`;
  rollbackSubmitting.value = true;
  rollbackError.value = null;

  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await app.requestStepUp({
        actionSummary: `Rollback Helm Release (${rel.namespace}/${rel.name} → v${targetRev})`,
        resourceId: targetId,
        action: 'helm.rollback',
        targetId,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken) {
      rollbackError.value = 'Step-up TOTP verification was cancelled.';
      return;
    }

    const res = await rollbackHelmRelease(rel.namespace, rel.name, targetRev, {
      clusterId: cleanClusterId.value,
      stepUpToken,
      approvalRequestId: rollbackApprovalId.value.trim() || undefined,
    });
    closeSubModals();
    await loadReleaseDetail();
    emit(
      'mutated',
      `Rolled back ${rel.namespace}/${rel.name} to v${targetRev} (new revision v${res.data.new_revision}).`,
    );
  } catch (err) {
    rollbackError.value = err instanceof Error ? err.message : 'Helm rollback failed.';
  } finally {
    rollbackSubmitting.value = false;
  }
}

async function submitUninstall(): Promise<void> {
  if (!props.release || uninstallSubmitting.value || uninstallApprovalError.value) return;
  const rel = props.release;
  const targetId = `${normalizeClusterTargetId(cleanClusterId.value)}:${rel.namespace}:${rel.name}`;
  uninstallSubmitting.value = true;
  uninstallError.value = null;

  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await app.requestStepUp({
        actionSummary: `Uninstall Helm Release (${rel.namespace}/${rel.name})`,
        resourceId: targetId,
        action: 'helm.uninstall',
        targetId,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken) {
      uninstallError.value = 'Step-up TOTP verification was cancelled.';
      return;
    }

    await uninstallHelmRelease(rel.namespace, rel.name, {
      clusterId: cleanClusterId.value,
      keepHistory: uninstallKeepHistory.value,
      stepUpToken,
      approvalRequestId: uninstallApprovalId.value.trim() || undefined,
    });
    closeSubModals();
    emit('mutated', `Uninstalled Helm release ${rel.namespace}/${rel.name}.`);
    emit('close');
  } catch (err) {
    uninstallError.value = err instanceof Error ? err.message : 'Helm uninstall failed.';
  } finally {
    uninstallSubmitting.value = false;
  }
}
</script>

<template>
  <SlideOverDrawer
    :open="open"
    :title="release ? `${release.name}` : 'Helm Release'"
    :subtitle="release ? `${release.namespace} · ${release.chart} (${release.chart_version})` : undefined"
    width="min(680px, 100vw)"
    @close="closeSubModals(); emit('close')"
  >
    <div v-if="release" class="helm-stack">
      <div class="underline-tabs" role="tablist" aria-label="Helm Release Tabs">
        <button
          type="button"
          role="tab"
          class="underline-tab"
          data-testid="helm-tab-overview"
          :aria-selected="activeTab === 'overview'"
          @click="activeTab = 'overview'"
        >
          Overview
        </button>
        <button
          type="button"
          role="tab"
          class="underline-tab"
          data-testid="helm-tab-values"
          :aria-selected="activeTab === 'values'"
          @click="activeTab = 'values'"
        >
          Values (Sanitized)
        </button>
        <button
          type="button"
          role="tab"
          class="underline-tab"
          data-testid="helm-tab-manifest"
          :aria-selected="activeTab === 'manifest'"
          @click="activeTab = 'manifest'"
        >
          Manifest &amp; Resources
        </button>
        <button
          type="button"
          role="tab"
          class="underline-tab"
          data-testid="helm-tab-revisions"
          :aria-selected="activeTab === 'revisions'"
          @click="activeTab = 'revisions'"
        >
          Revisions ({{ detail?.history.length ?? release.revision }})
        </button>
      </div>

      <div v-if="errorMessage" class="alert-banner" role="alert">
        <BaseIcon name="alert-circle" :size="16" />
        <span class="err-copy">{{ errorMessage }}</span>
        <button type="button" class="btn btn-secondary btn-xs" @click="loadReleaseDetail">Retry</button>
      </div>

      <div v-else-if="loading && !detail" class="muted-note">Loading Helm release details...</div>

      <template v-else-if="activeTab === 'overview'">
        <dl class="kv-grid">
          <div class="kv-row">
            <dt>Status</dt>
            <dd>
              <StatusDot
                :status="detail?.release.status ?? release.status"
                :label="helmStatusLabel(detail?.release.status ?? release.status)"
                :variant="helmStatusTone(detail?.release.status ?? release.status)"
              />
            </dd>
          </div>
          <div class="kv-row"><dt>Namespace</dt><dd class="font-mono">{{ release.namespace }}</dd></div>
          <div class="kv-row"><dt>Chart</dt><dd class="font-mono">{{ release.chart }} · {{ release.chart_version }}</dd></div>
          <div class="kv-row"><dt>App Version</dt><dd class="font-mono">{{ release.app_version ?? '--' }}</dd></div>
          <div class="kv-row"><dt>Current Revision</dt><dd class="font-mono">v{{ detail?.release.revision ?? release.revision }}</dd></div>
          <div class="kv-row"><dt>Updated</dt><dd class="font-mono">{{ formatRelativeTime(detail?.release.updated_at ?? release.updated_at) }}</dd></div>
          <div class="kv-row"><dt>Description</dt><dd>{{ detail?.release.description ?? release.description ?? '--' }}</dd></div>
        </dl>
        <div v-if="detail?.notes" class="code-section">
          <h3 class="section-cap font-mono">RELEASE NOTES</h3>
          <pre class="code-pre font-mono">{{ detail.notes }}</pre>
        </div>
      </template>

      <template v-else-if="activeTab === 'values'">
        <p class="muted-note">Sensitive keys (`password`, `secret`, `token`, `key`) are redacted server-side (`***`).</p>
        <pre class="code-pre font-mono">{{ JSON.stringify(detail?.values ?? {}, null, 2) }}</pre>
      </template>

      <template v-else-if="activeTab === 'manifest'">
        <div v-if="detail && detail.resources.length > 0" class="res-list">
          <div
            v-for="(res, idx) in detail.resources"
            :key="`${idx}:${res.kind}:${res.name}`"
            class="res-pill-row font-mono"
          >
            <span class="badge badge-k8s">{{ res.kind }}</span>
            <span>{{ res.namespace ? `${res.namespace}/` : '' }}{{ res.name }}</span>
            <span class="muted-note">{{ res.api_version }}</span>
          </div>
        </div>
        <pre class="code-pre font-mono">{{ detail?.manifest || 'No manifest resources recorded.' }}</pre>
      </template>

      <template v-else-if="activeTab === 'revisions'">
        <div v-if="diffError" class="alert-banner" role="alert">
          <BaseIcon name="alert-circle" :size="16" /><span>{{ diffError }}</span>
        </div>

        <div class="rev-table-wrap">
          <table class="operational-table">
            <thead>
              <tr>
                <th scope="col">Rev</th>
                <th scope="col">Status</th>
                <th scope="col">Chart</th>
                <th scope="col">Updated</th>
                <th scope="col" class="text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="rev in detail?.history ?? []" :key="rev.revision">
                <td class="font-mono">v{{ rev.revision }}</td>
                <td>
                  <StatusDot
                    :status="rev.status"
                    :label="helmStatusLabel(rev.status)"
                    :variant="helmStatusTone(rev.status)"
                  />
                </td>
                <td class="font-mono">{{ rev.chart_version }}</td>
                <td class="font-mono">{{ formatRelativeTime(rev.updated_at) }}</td>
                <td class="text-right">
                  <div class="row-actions">
                    <button
                      v-if="isOperatorOrHigher"
                      type="button"
                      class="btn btn-secondary btn-xs"
                      :data-testid="`helm-diff-rev-${rev.revision}`"
                      :disabled="diffingRev === rev.revision"
                      @click="compareDiff(rev.revision)"
                    >
                      {{ diffingRev === rev.revision ? 'Diffing...' : 'Compare Diff' }}
                    </button>
                    <button
                      v-if="isAdmin && rev.revision !== (detail?.release.revision ?? release.revision)"
                      type="button"
                      class="btn btn-secondary btn-xs"
                      :data-testid="`helm-rollback-rev-${rev.revision}`"
                      @click="openRollbackModal(rev.revision)"
                    >
                      Rollback
                    </button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <div v-if="diffResult" class="diff-box" data-testid="helm-diff-result">
          <div class="diff-box-head">
            <span class="font-semibold">
              Revision Diff: v{{ diffResult.current_revision }} vs v{{ diffResult.target_revision }}
            </span>
            <span class="badge" :class="diffResult.changed ? 'badge-amber' : 'badge-neutral'">
              {{ diffResult.changed ? 'Changed' : 'No Changes' }}
            </span>
          </div>
          <div class="diff-panes">
            <div class="diff-col">
              <span class="section-cap font-mono">Current (v{{ diffResult.current_revision }})</span>
              <pre class="code-pre font-mono">{{ diffResult.current_manifest || '--' }}</pre>
            </div>
            <div class="diff-col">
              <span class="section-cap font-mono">Target (v{{ diffResult.target_revision }})</span>
              <pre class="code-pre font-mono">{{ diffResult.target_manifest || '--' }}</pre>
            </div>
          </div>
        </div>
      </template>
    </div>

    <template v-if="release && isAdmin" #footer>
      <button
        type="button"
        class="btn btn-danger"
        data-testid="helm-open-uninstall-btn"
        @click="openUninstallModal"
      >
        Uninstall Release
      </button>
    </template>
  </SlideOverDrawer>

  <!-- Rollback Confirmation Modal -->
  <Teleport to="body">
    <div v-if="rollbackTargetRev !== null && release" class="modal-backdrop" @click.self="!rollbackSubmitting && closeSubModals()">
      <section class="modal-dialog helm-modal" role="dialog" aria-modal="true" :aria-labelledby="rbTitleId">
        <header class="modal-head">
          <h2 :id="rbTitleId" class="modal-title">Rollback Helm Release</h2>
          <button type="button" class="btn btn-ghost icon-btn" aria-label="Close modal" :disabled="rollbackSubmitting" @click="closeSubModals">
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div v-if="rollbackError" class="alert-banner modal-alert" role="alert">
          <BaseIcon name="alert-circle" :size="16" /><span>{{ rollbackError }}</span>
        </div>

        <form class="gate-form" data-testid="helm-rollback-form" @submit.prevent="submitRollback">
          <div class="warn-banner" role="status">
            <BaseIcon name="shield" :size="16" />
            <div>
              <strong>Rollback {{ release.namespace }}/{{ release.name }} to v{{ rollbackTargetRev }}</strong>
              <p>Requires <strong>Admin</strong>, <strong>30s Step-Up TOTP</strong> (<code>helm.rollback</code>), and optional 4-Eyes approval.</p>
            </div>
          </div>

          <div class="field-group">
            <label :for="rbAprId" class="field-label">
              4-Eyes Approval Request ID (X-Approval-Request-Id{{ requireFourEyes ? ' — Required by Policy' : ' — Optional UUID' }})
            </label>
            <input
              :id="rbAprId"
              v-model="rollbackApprovalId"
              data-testid="helm-rollback-approval-input"
              type="text"
              class="input font-mono"
              placeholder="01935a7b-4f10-7000-8000-000000000088"
              :disabled="rollbackSubmitting"
            />
            <span v-if="rollbackApprovalError" class="field-err">{{ rollbackApprovalError }}</span>
          </div>

          <div v-if="rollbackHelper" class="helper-wrap">
            <button type="button" class="btn btn-ghost btn-xs" @click="helperExpanded = !helperExpanded">
              {{ helperExpanded ? 'Hide' : 'Show' }} Canonical 4-Eyes Payload Helper
            </button>
            <div v-if="helperExpanded" class="helper-payload">
              <div class="helper-row">
                <span>Action: <code>{{ rollbackHelper.action_kind }}</code></span>
                <span>Target: <code>{{ rollbackHelper.target_id }}</code></span>
              </div>
              <pre class="helper-json font-mono">{{ rollbackHelper.canonical_json }}</pre>
              <div class="helper-actions">
                <button type="button" class="btn btn-secondary btn-xs" @click="copyHelperText('json', rollbackHelper.canonical_json)">
                  {{ copiedField === 'json' ? 'Copied JSON' : 'Copy Canonical JSON' }}
                </button>
                <button v-if="helperSha256" type="button" class="btn btn-secondary btn-xs" @click="copyHelperText('sha', helperSha256)">
                  {{ copiedField === 'sha' ? 'Copied SHA-256' : `Copy SHA-256 (${truncateDigest(helperSha256, 10)})` }}
                </button>
              </div>
            </div>
          </div>

          <div class="modal-actions">
            <button type="button" class="btn btn-secondary" :disabled="rollbackSubmitting" @click="closeSubModals">Cancel</button>
            <button type="submit" class="btn btn-primary" :disabled="rollbackSubmitting || Boolean(rollbackApprovalError)">
              <span v-if="rollbackSubmitting" class="spinner" aria-hidden="true" />
              <span>Confirm Rollback</span>
            </button>
          </div>
        </form>
      </section>
    </div>
  </Teleport>

  <!-- Uninstall Confirmation Modal -->
  <Teleport to="body">
    <div v-if="uninstallOpen && release" class="modal-backdrop" @click.self="!uninstallSubmitting && closeSubModals()">
      <section class="modal-dialog helm-modal" role="dialog" aria-modal="true" :aria-labelledby="unTitleId">
        <header class="modal-head">
          <h2 :id="unTitleId" class="modal-title">Uninstall Helm Release</h2>
          <button type="button" class="btn btn-ghost icon-btn" aria-label="Close modal" :disabled="uninstallSubmitting" @click="closeSubModals">
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div v-if="uninstallError" class="alert-banner modal-alert" role="alert">
          <BaseIcon name="alert-circle" :size="16" /><span>{{ uninstallError }}</span>
        </div>

        <form class="gate-form" data-testid="helm-uninstall-form" @submit.prevent="submitUninstall">
          <div class="warn-banner" role="status">
            <BaseIcon name="shield" :size="16" />
            <div>
              <strong>Uninstall {{ release.namespace }}/{{ release.name }}</strong>
              <p>Deletes all managed release Kubernetes resources. Requires <strong>Admin</strong>, <strong>30s Step-Up TOTP</strong> (<code>helm.uninstall</code>), and optional 4-Eyes approval.</p>
            </div>
          </div>

          <label :for="unKeepId" class="check-row">
            <input
              :id="unKeepId"
              v-model="uninstallKeepHistory"
              data-testid="helm-uninstall-keep-history"
              type="checkbox"
              class="ui-switch"
              :disabled="uninstallSubmitting"
            />
            <span>Keep release revision history (<code>--keep-history</code>)</span>
          </label>

          <div class="field-group">
            <label :for="unAprId" class="field-label">
              4-Eyes Approval Request ID (X-Approval-Request-Id{{ requireFourEyes ? ' — Required by Policy' : ' — Optional UUID' }})
            </label>
            <input
              :id="unAprId"
              v-model="uninstallApprovalId"
              data-testid="helm-uninstall-approval-input"
              type="text"
              class="input font-mono"
              placeholder="01935a7b-4f10-7000-8000-000000000088"
              :disabled="uninstallSubmitting"
            />
            <span v-if="uninstallApprovalError" class="field-err">{{ uninstallApprovalError }}</span>
          </div>

          <div v-if="uninstallHelper" class="helper-wrap">
            <button type="button" class="btn btn-ghost btn-xs" @click="helperExpanded = !helperExpanded">
              {{ helperExpanded ? 'Hide' : 'Show' }} Canonical 4-Eyes Payload Helper
            </button>
            <div v-if="helperExpanded" class="helper-payload">
              <div class="helper-row">
                <span>Action: <code>{{ uninstallHelper.action_kind }}</code></span>
                <span>Target: <code>{{ uninstallHelper.target_id }}</code></span>
              </div>
              <pre class="helper-json font-mono">{{ uninstallHelper.canonical_json }}</pre>
              <div class="helper-actions">
                <button type="button" class="btn btn-secondary btn-xs" @click="copyHelperText('json', uninstallHelper.canonical_json)">
                  {{ copiedField === 'json' ? 'Copied JSON' : 'Copy Canonical JSON' }}
                </button>
                <button v-if="helperSha256" type="button" class="btn btn-secondary btn-xs" @click="copyHelperText('sha', helperSha256)">
                  {{ copiedField === 'sha' ? 'Copied SHA-256' : `Copy SHA-256 (${truncateDigest(helperSha256, 10)})` }}
                </button>
              </div>
            </div>
          </div>

          <div class="modal-actions">
            <button type="button" class="btn btn-secondary" :disabled="uninstallSubmitting" @click="closeSubModals">Cancel</button>
            <button type="submit" class="btn btn-danger" :disabled="uninstallSubmitting || Boolean(uninstallApprovalError)">
              <span v-if="uninstallSubmitting" class="spinner" aria-hidden="true" />
              <span>Uninstall Release</span>
            </button>
          </div>
        </form>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.helm-stack { display: flex; flex-direction: column; gap: 16px; }
.err-copy { flex: 1; }
.muted-note { font-size: var(--text-caption); color: var(--text-muted); }
.kv-grid { margin: 0; display: flex; flex-direction: column; gap: 8px; }
.kv-row { display: flex; justify-content: space-between; gap: 12px; padding-bottom: 8px; border-bottom: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.kv-row dt { color: var(--text-muted); }
.kv-row dd { margin: 0; word-break: break-word; text-align: right; }
.code-section { display: flex; flex-direction: column; gap: 8px; }
.section-cap { font-size: 11px; font-weight: 600; color: var(--text-muted); }
.code-pre {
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
.res-list { display: flex; flex-direction: column; gap: 8px; }
.res-pill-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; font-size: var(--text-caption); padding: 8px; border-radius: var(--rounded-sm); background-color: var(--bg-surface); border: 1px solid var(--color-border-subtle); }
.rev-table-wrap { border: 1px solid var(--color-border-subtle); border-radius: var(--rounded-md); overflow-x: auto; }
.row-actions { display: inline-flex; align-items: center; gap: 8px; justify-content: flex-end; }
.diff-box { display: flex; flex-direction: column; gap: 8px; padding: 12px; border-radius: var(--rounded-md); background-color: var(--bg-surface); border: 1px solid var(--color-border-strong); }
.diff-box-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; font-size: var(--text-caption); }
.diff-panes { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; }
.diff-col { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.helm-modal { width: min(560px, 95vw); }
.modal-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.modal-alert { margin-top: 12px; }
.gate-form { margin-top: 12px; display: flex; flex-direction: column; gap: 12px; }
.warn-banner {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  padding: 8px 12px;
  border-radius: var(--rounded-md);
  background-color: var(--color-status-warning-bg);
  border: 1px solid var(--color-status-warning-border);
  color: var(--color-status-warning);
  font-size: var(--text-caption);
}
.warn-banner p { margin-top: 4px; }
.check-row { display: inline-flex; min-height: 24px; align-items: center; gap: 8px; font-size: var(--text-caption); cursor: pointer; }
.field-err { font-size: var(--text-caption); color: var(--color-status-offline); }
.helper-wrap { display: flex; flex-direction: column; align-items: flex-start; gap: 8px; }
.helper-payload { width: 100%; padding: 8px 12px; border-radius: var(--rounded-sm); background-color: var(--bg-terminal); border: 1px solid var(--color-border-subtle); display: flex; flex-direction: column; gap: 8px; }
.helper-row { display: flex; flex-wrap: wrap; gap: 12px; font-size: 11px; color: var(--text-secondary); }
.helper-json { margin: 0; font-size: 11px; white-space: pre-wrap; word-break: break-all; }
.helper-actions { display: flex; gap: 8px; flex-wrap: wrap; }
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
@media (max-width: 767.98px) {
  .diff-panes { grid-template-columns: 1fr; }
}
</style>
