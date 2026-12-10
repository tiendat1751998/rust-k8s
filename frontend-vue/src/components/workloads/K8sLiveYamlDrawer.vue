<script setup lang="ts">
import { computed, onBeforeUnmount, onUnmounted, ref, watch } from 'vue';
import {
  isFourEyesApprovalRequiredError,
  validateOptionalApprovalUuid,
} from '@/api/approvals';
import { NIL_CLUSTER_UUID } from '@/api/k8sExtended';
import {
  ACTION_K8S_KUBE_SYSTEM_MUTATE,
  K8S_OPS_EXPLORER_KIND,
  MAX_K8S_YAML_BYTES,
  STEP_UP_K8S_RESOURCE_APPLY,
  applyK8sResourceYaml,
  buildK8sYamlApplyApprovalPayload,
  dryRunDiffK8sResourceYaml,
  getK8sResourceYaml,
  isConflictError,
  isK8sOpsClusterScoped,
  isPrivilegedK8sResource,
  k8sOpsCanonicalKind,
  normalizeK8sOpsKind,
  type K8sYamlDryRunDiffResponse,
} from '@/api/k8sOps';
import type { K8sExplorerItemDto } from '@/api/workloads';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import { formatBytes, isAbortError, workloadKindLabel } from '@/utils/format';

const DIFF_LINE_KIND = {
  ADD: 'add',
  DEL: 'del',
  HUNK: 'hunk',
  HEADER: 'header',
  CTX: 'ctx',
} as const;
type DiffLineKind = (typeof DIFF_LINE_KIND)[keyof typeof DIFF_LINE_KIND];

const props = withDefaults(
  defineProps<{
    open: boolean;
    target: K8sExplorerItemDto | null;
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
  applied: [message: string];
  'open-secret-inspector': [item: K8sExplorerItemDto];
}>();

const app = useAppStore();
const auth = useAuthStore();

const loading = ref(false);
const diffing = ref(false);
const applying = ref(false);
const yamlDraft = ref('');
const originalYaml = ref('');
const resourceVersion = ref<string | null>(null);
const resourceUid = ref<string | null>(null);
const maskedSecret = ref(false);
const diffResult = ref<K8sYamlDryRunDiffResponse | null>(null);
const loadError = ref<string | null>(null);
const actionError = ref<string | null>(null);
const conflictMessage = ref<string | null>(null);
const noticeMessage = ref<string | null>(null);
const approvalRequestId = ref('');
const serverRequiresFourEyes = ref(false);
const approvalPayload = ref<Record<string, unknown> | null>(null);
const gutterRef = ref<HTMLPreElement | null>(null);

let loadController: AbortController | null = null;
let diffController: AbortController | null = null;
let loadEpoch = 0;
let diffEpoch = 0;
let applyEpoch = 0;
let payloadEpoch = 0;
let awaitingStepUp = false;

const targetKind = computed(() =>
  props.target ? normalizeK8sOpsKind(props.target.kind) : K8S_OPS_EXPLORER_KIND.POD,
);
const canonicalKind = computed(() => k8sOpsCanonicalKind(targetKind.value));
const isSecretTarget = computed(
  () => targetKind.value === K8S_OPS_EXPLORER_KIND.SECRET || maskedSecret.value,
);
const isEventTarget = computed(() => targetKind.value === K8S_OPS_EXPLORER_KIND.EVENT);
const isReadOnlyTarget = computed(() => isSecretTarget.value || isEventTarget.value);

const resolvedClusterId = computed(() => {
  if (props.target?.cluster_id?.trim()) return props.target.cluster_id.trim();
  if (props.clusterId && props.clusterId !== 'all') return props.clusterId.trim();
  return '';
});

const effectiveNsSegment = computed(() => {
  if (!props.target) return 'default';
  return isK8sOpsClusterScoped(targetKind.value) ? '_' : (props.target.namespace?.trim() || 'default');
});

const isPrivilegedTarget = computed(() => {
  if (!props.target) return false;
  return (
    Boolean(diffResult.value?.has_privileged_scope) ||
    isPrivilegedK8sResource(targetKind.value, props.target.namespace)
  );
});

const canEditAndApply = computed(() => {
  if (isReadOnlyTarget.value) return false;
  return isPrivilegedTarget.value ? props.isAdmin : props.isOperatorOrHigher;
});

const targetBinding = computed(() => {
  if (!props.target) return '';
  const cid = resolvedClusterId.value || NIL_CLUSTER_UUID;
  return `${cid}:${canonicalKind.value}:${effectiveNsSegment.value}:${props.target.name}`;
});

const lineCount = computed(() => Math.max(1, yamlDraft.value.split('\n').length));
const lineNumbersText = computed(() =>
  Array.from({ length: lineCount.value }, (_, i) => String(i + 1)).join('\n'),
);
const yamlBytes = computed(() => new TextEncoder().encode(yamlDraft.value).byteLength);
const exceedsByteLimit = computed(() => yamlBytes.value > MAX_K8S_YAML_BYTES);
const hasUnsavedChanges = computed(() => yamlDraft.value !== originalYaml.value);
const isBusy = computed(() => loading.value || diffing.value || applying.value);

const parsedDiffLines = computed(() => {
  const raw = diffResult.value?.unified_diff ?? '';
  if (!raw) return [];
  return raw.split('\n').map((line, idx) => {
    let lineType: DiffLineKind = DIFF_LINE_KIND.CTX;
    if (line.startsWith('+++') || line.startsWith('---')) lineType = DIFF_LINE_KIND.HEADER;
    else if (line.startsWith('@@')) lineType = DIFF_LINE_KIND.HUNK;
    else if (line.startsWith('+')) lineType = DIFF_LINE_KIND.ADD;
    else if (line.startsWith('-')) lineType = DIFF_LINE_KIND.DEL;
    return { idx, line, lineType };
  });
});

const showFourEyes = computed(
  () =>
    canEditAndApply.value &&
    (serverRequiresFourEyes.value || (isPrivilegedTarget.value && props.requireFourEyes)),
);

const drawerSubtitle = computed(() => {
  if (!props.target) return '';
  const nsLabel = isK8sOpsClusterScoped(targetKind.value)
    ? 'cluster-scoped'
    : (props.target.namespace ?? 'default');
  return `${workloadKindLabel(targetKind.value)} · ${nsLabel}/${props.target.name}`;
});

function syncGutterScroll(event: Event): void {
  const ta = event.target as HTMLTextAreaElement | null;
  if (ta && gutterRef.value) {
    gutterRef.value.scrollTop = ta.scrollTop;
  }
}

function cancelPendingStepUp(): void {
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
}

function abortLoad(): void {
  loadEpoch += 1;
  loadController?.abort();
  loadController = null;
  loading.value = false;
}

function abortDiff(): void {
  diffEpoch += 1;
  diffController?.abort();
  diffController = null;
  diffing.value = false;
}

function resetState(): void {
  abortLoad();
  abortDiff();
  applyEpoch += 1;
  payloadEpoch += 1;
  cancelPendingStepUp();
  applying.value = false;
  yamlDraft.value = '';
  originalYaml.value = '';
  resourceVersion.value = null;
  resourceUid.value = null;
  maskedSecret.value = false;
  diffResult.value = null;
  loadError.value = null;
  actionError.value = null;
  conflictMessage.value = null;
  noticeMessage.value = null;
  approvalRequestId.value = '';
  serverRequiresFourEyes.value = false;
  approvalPayload.value = null;
}

async function recomputeApprovalPayload(): Promise<void> {
  const myEpoch = ++payloadEpoch;
  if (!props.target || !resourceVersion.value || !showFourEyes.value) {
    approvalPayload.value = null;
    return;
  }
  const built = await buildK8sYamlApplyApprovalPayload({
    clusterId: resolvedClusterId.value || null,
    kind: targetKind.value,
    namespace: props.target.namespace,
    name: props.target.name,
    expectedResourceVersion: resourceVersion.value,
    yaml: yamlDraft.value,
  });
  if (myEpoch === payloadEpoch) {
    approvalPayload.value = built;
  }
}

async function loadLiveYaml(): Promise<void> {
  if (!props.open || !props.target) return;
  abortDiff();
  loadController?.abort();
  const ctrl = new AbortController();
  loadController = ctrl;
  const myEpoch = ++loadEpoch;
  const wsAtStart = auth.workspaceId;
  const targetKey = `${canonicalKind.value}:${effectiveNsSegment.value}:${props.target.name}`;
  const isLoadCurrent = (): boolean =>
    myEpoch === loadEpoch &&
    !ctrl.signal.aborted &&
    props.open &&
    auth.workspaceId === wsAtStart &&
    `${canonicalKind.value}:${effectiveNsSegment.value}:${props.target?.name ?? ''}` === targetKey;

  loading.value = true;
  loadError.value = null;
  actionError.value = null;
  conflictMessage.value = null;
  diffResult.value = null;

  try {
    const res = await getK8sResourceYaml(
      targetKind.value,
      props.target.namespace,
      props.target.name,
      resolvedClusterId.value || undefined,
      ctrl.signal,
    );
    if (!isLoadCurrent()) return;
    yamlDraft.value = res.data?.yaml ?? '';
    originalYaml.value = yamlDraft.value;
    resourceVersion.value = res.data?.resource_version ?? null;
    resourceUid.value = res.data?.uid ?? null;
    maskedSecret.value = Boolean(res.data?.masked);
    void recomputeApprovalPayload();
  } catch (err) {
    if (isAbortError(err) || !isLoadCurrent()) return;
    loadError.value = err instanceof Error ? err.message : 'Failed to load live Kubernetes YAML.';
  } finally {
    if (myEpoch === loadEpoch) {
      loading.value = false;
      if (loadController === ctrl) loadController = null;
    }
  }
}

async function runDryRunDiff(): Promise<void> {
  if (!props.target || isReadOnlyTarget.value || isBusy.value || exceedsByteLimit.value) return;
  diffController?.abort();
  const ctrl = new AbortController();
  diffController = ctrl;
  const myDiffEpoch = ++diffEpoch;
  const wsAtStart = auth.workspaceId;
  const targetKey = `${canonicalKind.value}:${effectiveNsSegment.value}:${props.target.name}`;
  const isDiffCurrent = (): boolean =>
    myDiffEpoch === diffEpoch &&
    !ctrl.signal.aborted &&
    props.open &&
    auth.workspaceId === wsAtStart &&
    `${canonicalKind.value}:${effectiveNsSegment.value}:${props.target?.name ?? ''}` === targetKey;

  diffing.value = true;
  actionError.value = null;
  conflictMessage.value = null;
  noticeMessage.value = null;

  try {
    const res = await dryRunDiffK8sResourceYaml(
      targetKind.value,
      props.target.namespace,
      props.target.name,
      {
        yaml: yamlDraft.value,
        expected_resource_version: resourceVersion.value ?? undefined,
        cluster_id: resolvedClusterId.value || undefined,
      },
      ctrl.signal,
    );
    if (!isDiffCurrent()) return;
    diffResult.value = res.data;
    void recomputeApprovalPayload();
  } catch (err) {
    if (isAbortError(err) || !isDiffCurrent()) return;
    actionError.value = err instanceof Error ? err.message : 'Dry-run diff failed.';
  } finally {
    if (myDiffEpoch === diffEpoch) {
      diffing.value = false;
      if (diffController === ctrl) diffController = null;
    }
  }
}

async function handleApplyYaml(): Promise<void> {
  if (!props.target || !canEditAndApply.value || isBusy.value || exceedsByteLimit.value) return;
  const rv = resourceVersion.value?.trim();
  if (!rv) {
    actionError.value = 'Live resourceVersion is missing; reload YAML before applying.';
    return;
  }
  const approvalErr = validateOptionalApprovalUuid(approvalRequestId.value);
  if (approvalErr) {
    actionError.value = approvalErr;
    return;
  }
  abortLoad();
  abortDiff();
  const myApplyEpoch = ++applyEpoch;
  const wsAtStart = auth.workspaceId;
  const targetName = props.target.name;
  const targetKindVal = targetKind.value;
  const targetKey = `${canonicalKind.value}:${effectiveNsSegment.value}:${targetName}`;
  const isApplyCurrent = (): boolean =>
    myApplyEpoch === applyEpoch &&
    props.open &&
    auth.workspaceId === wsAtStart &&
    `${canonicalKind.value}:${effectiveNsSegment.value}:${props.target?.name ?? ''}` === targetKey;

  applying.value = true;
  actionError.value = null;
  conflictMessage.value = null;
  noticeMessage.value = null;

  try {
    let stepUpToken: string | undefined;
    if (isPrivilegedTarget.value) {
      awaitingStepUp = true;
      let token: string | null = null;
      try {
        token = await app.requestStepUp({
          actionSummary: `Apply Privileged YAML (${canonicalKind.value} ${effectiveNsSegment.value}/${targetName})`,
          resourceId: targetBinding.value,
          action: STEP_UP_K8S_RESOURCE_APPLY,
          targetId: targetBinding.value,
        });
      } finally {
        awaitingStepUp = false;
      }
      if (!token || !isApplyCurrent()) return;
      stepUpToken = token;
    }

    const res = await applyK8sResourceYaml(
      targetKindVal,
      props.target.namespace,
      targetName,
      {
        yaml: yamlDraft.value,
        expected_resource_version: rv,
        cluster_id: resolvedClusterId.value || undefined,
      },
      stepUpToken,
      { approvalRequestId: approvalRequestId.value.trim() || undefined },
    );

    if (!isApplyCurrent()) return;
    if (res.data?.resource_version) {
      resourceVersion.value = res.data.resource_version;
    }
    originalYaml.value = yamlDraft.value;
    diffResult.value = null;
    approvalRequestId.value = '';
    serverRequiresFourEyes.value = false;
    const msg = `Applied ${workloadKindLabel(targetKindVal)} "${targetName}" (rv ${res.data?.resource_version ?? 'updated'}).`;
    noticeMessage.value = msg;
    emit('applied', msg);
  } catch (err) {
    if (!isApplyCurrent()) return;
    if (isConflictError(err)) {
      conflictMessage.value =
        err instanceof Error
          ? err.message
          : 'Resource was modified concurrently (409 Conflict). Reload live YAML and retry.';
    } else {
      if (isFourEyesApprovalRequiredError(err)) {
        serverRequiresFourEyes.value = true;
        void recomputeApprovalPayload();
      }
      actionError.value = err instanceof Error ? err.message : 'Failed to apply Kubernetes YAML.';
    }
  } finally {
    if (myApplyEpoch === applyEpoch) {
      applying.value = false;
    }
  }
}

watch(
  [() => props.open, () => props.target?.kind, () => props.target?.namespace, () => props.target?.name, () => props.clusterId],
  ([isOpen]) => {
    resetState();
    if (isOpen && props.target) {
      void loadLiveYaml();
    }
  },
  { immediate: true },
);

watch([yamlDraft, resourceVersion, showFourEyes], () => {
  void recomputeApprovalPayload();
});

watch(
  () => auth.workspaceId,
  () => {
    resetState();
  },
);

onBeforeUnmount(() => {
  resetState();
});

onUnmounted(() => {
  resetState();
});
</script>

<template>
  <SlideOverDrawer
    :open="open"
    title="Live Kubernetes YAML Editor"
    :subtitle="drawerSubtitle"
    width="min(840px, 100vw)"
    @close="!applying && emit('close')"
  >
    <template #header-extra>
      <span v-if="resourceVersion" class="badge badge-neutral font-mono" data-testid="k8s-yaml-rv-badge">
        rv {{ resourceVersion }}
      </span>
      <span v-if="maskedSecret" class="badge badge-amber" data-testid="k8s-yaml-masked-badge">
        Masked
      </span>
      <button
        type="button"
        class="btn btn-secondary btn-xs"
        data-testid="k8s-yaml-reload-btn"
        :disabled="isBusy"
        @click="loadLiveYaml"
      >
        <span v-if="loading" class="spinner" aria-hidden="true" />
        <BaseIcon v-else name="refresh" :size="13" />
        <span>Reload</span>
      </button>
    </template>

    <div class="yaml-drawer-body" data-testid="k8s-live-yaml-drawer">
      <div v-if="isSecretTarget && target" class="info-banner" role="status" data-testid="k8s-yaml-secret-redirect">
        <BaseIcon name="lock" :size="15" />
        <span class="banner-copy">
          Kubernetes Secret values are masked in Live YAML. Use the dedicated Secret Inspector to reveal or edit Base64/UTF-8 keys safely.
        </span>
        <button
          type="button"
          class="btn btn-primary btn-xs"
          data-testid="k8s-yaml-open-secret-inspector-btn"
          @click="emit('open-secret-inspector', target)"
        >
          Open Secret Inspector
        </button>
      </div>

      <div v-if="loadError" class="alert-banner" role="alert">
        <BaseIcon name="alert-circle" :size="15" />
        <span class="banner-copy">{{ loadError }}</span>
        <button type="button" class="btn btn-secondary btn-xs" :disabled="isBusy" @click="loadLiveYaml">Retry</button>
      </div>

      <div v-if="actionError" class="alert-banner" role="alert" data-testid="k8s-yaml-error-banner">
        <BaseIcon name="alert-circle" :size="15" />
        <span class="banner-copy">{{ actionError }}</span>
      </div>

      <div v-if="conflictMessage" class="conflict-banner" role="alert" data-testid="k8s-yaml-conflict-banner">
        <BaseIcon name="alert-triangle" :size="15" />
        <span class="banner-copy">{{ conflictMessage }}</span>
        <button type="button" class="btn btn-secondary btn-xs" data-testid="k8s-yaml-conflict-reload-btn" :disabled="isBusy" @click="loadLiveYaml">
          Reload Live YAML
        </button>
      </div>

      <div v-if="diffResult?.stale" class="conflict-banner" role="status" data-testid="k8s-yaml-stale-banner">
        <BaseIcon name="alert-triangle" :size="15" />
        <span class="banner-copy">
          Stale version detected: cluster live resourceVersion is now <strong class="font-mono">{{ diffResult.live_resource_version ?? 'changed' }}</strong>. Reload before applying.
        </span>
        <button type="button" class="btn btn-secondary btn-xs" :disabled="isBusy" @click="loadLiveYaml">Reload Live</button>
      </div>

      <div v-if="noticeMessage" class="notice-banner" role="status">
        <span>{{ noticeMessage }}</span>
      </div>

      <div class="meta-strip">
        <div class="meta-left">
          <span v-if="resourceUid" class="sub-copy font-mono">UID: {{ resourceUid.slice(0, 12) }}</span>
          <span v-if="isPrivilegedTarget" class="badge badge-amber">Privileged Scope (Admin)</span>
          <span v-if="hasUnsavedChanges" class="badge badge-k8s">Modified</span>
        </div>
        <div class="meta-right">
          <span class="sub-copy font-mono" :class="{ 'text-danger': exceedsByteLimit }">
            {{ formatBytes(yamlBytes) }} / {{ formatBytes(MAX_K8S_YAML_BYTES) }} · {{ lineCount }} lines
          </span>
          <CopyButton :value="yamlDraft" label="Copy YAML" size="xs" />
        </div>
      </div>

      <div v-if="loading && !yamlDraft" class="yaml-skeleton" aria-busy="true">
        <USkeleton class="h-12 w-full" />
        <USkeleton class="h-48 w-full" />
      </div>

      <div v-else class="code-editor-shell">
        <pre ref="gutterRef" class="line-gutter font-mono" aria-hidden="true" data-testid="k8s-yaml-gutter">{{ lineNumbersText }}</pre>
        <textarea
          v-model="yamlDraft"
          class="code-textarea font-mono"
          data-testid="k8s-yaml-textarea"
          spellcheck="false"
          wrap="off"
          aria-label="Live Kubernetes resource YAML"
          :readonly="isReadOnlyTarget || !canEditAndApply"
          :disabled="applying"
          @scroll="syncGutterScroll"
        />
      </div>

      <section v-if="diffResult" class="diff-section" data-testid="k8s-yaml-diff-view">
        <div class="diff-head">
          <span class="field-label">Server-Side Dry-Run Unified Diff</span>
          <span class="badge" :class="diffResult.changed ? 'badge-k8s' : 'badge-neutral'">
            {{ diffResult.changed ? 'Changes Detected' : 'No Diff' }}
          </span>
        </div>
        <div v-if="parsedDiffLines.length === 0" class="sub-copy">
          Manifest matches live cluster state after Server-Side Apply normalization.
        </div>
        <div v-else class="diff-pane font-mono">
          <div
            v-for="row in parsedDiffLines"
            :key="row.idx"
            class="diff-line"
            :class="`diff-${row.lineType}`"
          >{{ row.line || ' ' }}</div>
        </div>
      </section>

      <FourEyesApprovalBar
        v-if="showFourEyes"
        v-model="approvalRequestId"
        :action-kind="ACTION_K8S_KUBE_SYSTEM_MUTATE"
        :target-id="targetBinding"
        :target-label="`${canonicalKind}/${effectiveNsSegment}/${target?.name ?? ''}`"
        :payload="approvalPayload"
        :mandatory="requireFourEyes || serverRequiresFourEyes"
        input-test-id="k8s-yaml-approval-input"
        queue-btn-test-id="k8s-yaml-request-approval-btn"
        :disabled="applying"
      />
    </div>

    <template #footer>
      <button type="button" class="btn btn-secondary" :disabled="applying" @click="emit('close')">
        Close
      </button>
      <button
        v-if="!isReadOnlyTarget && isOperatorOrHigher"
        type="button"
        class="btn btn-secondary"
        data-testid="k8s-yaml-diff-btn"
        :disabled="isBusy || !yamlDraft.trim() || exceedsByteLimit"
        @click="runDryRunDiff"
      >
        <span v-if="diffing" class="spinner" aria-hidden="true" />
        <span>{{ diffing ? 'Diffing...' : 'Dry-Run Diff' }}</span>
      </button>
      <button
        v-if="canEditAndApply"
        type="button"
        class="btn btn-primary"
        data-testid="k8s-yaml-apply-btn"
        :disabled="isBusy || !yamlDraft.trim() || !resourceVersion || exceedsByteLimit"
        @click="handleApplyYaml"
      >
        <span v-if="applying" class="spinner" aria-hidden="true" />
        <span>{{ applying ? 'Applying...' : 'Apply YAML' }}</span>
      </button>
    </template>
  </SlideOverDrawer>
</template>

<style scoped>
.yaml-drawer-body { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.meta-strip, .meta-left, .meta-right, .diff-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.text-danger { color: var(--color-status-offline); }
.banner-copy { flex: 1; min-width: 0; }
.info-banner { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; padding: 10px 12px; border-radius: var(--rounded-md); background-color: var(--bg-pill-sky); border: 1px solid var(--border-pill-sky); color: var(--fg-pill-sky); font-size: var(--text-caption); }
.conflict-banner { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; padding: 10px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); font-size: var(--text-caption); }
.notice-banner { display: flex; align-items: center; gap: 8px; padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); color: var(--text-primary); }
.yaml-skeleton { display: flex; flex-direction: column; gap: 8px; }
.code-editor-shell { display: grid; grid-template-columns: 46px minmax(0, 1fr); border: 1px solid var(--color-border-strong); border-radius: var(--rounded-md); background-color: var(--bg-terminal); overflow: hidden; height: min(400px, 46vh); }
.line-gutter { margin: 0; padding: 10px 8px; border-right: 1px solid var(--color-border-subtle); background-color: var(--surface-1); color: var(--text-muted); font-size: 12px; line-height: 1.5; text-align: right; overflow: hidden; user-select: none; white-space: pre; }
.code-textarea { width: 100%; height: 100%; margin: 0; padding: 10px 12px; border: 0; background-color: transparent; color: var(--text-primary); font-size: 12px; line-height: 1.5; resize: none; overflow: auto; }
.code-textarea:focus { outline: none; }
.diff-section { display: flex; flex-direction: column; gap: 8px; padding: 12px; border-radius: var(--rounded-md); background-color: var(--surface-1); border: 1px solid var(--color-border-subtle); }
.diff-pane { max-height: 240px; overflow: auto; border-radius: var(--rounded-sm); background-color: var(--bg-terminal); border: 1px solid var(--color-border-subtle); font-size: 12px; line-height: 1.45; }
.diff-line { padding: 1px 10px; white-space: pre; }
.diff-add { background-color: var(--bg-pill-emerald); color: var(--fg-pill-emerald); }
.diff-del { background-color: var(--bg-pill-rose); color: var(--fg-pill-rose); }
.diff-hunk { background-color: var(--bg-pill-sky); color: var(--fg-pill-sky); font-weight: 600; }
.diff-header { color: var(--text-muted); font-weight: 600; }
.diff-ctx { color: var(--text-secondary); }
</style>
