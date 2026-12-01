<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, useId, watch } from 'vue';
import { computeCanonicalSha256Hex, validateOptionalApprovalUuid } from '@/api/approvals';
import type { ClusterSummaryDto } from '@/api/hosts';
import {
  applyK8sManifest,
  buildK8sApplyApprovalHelper,
  detectPrivilegedK8sYaml,
  diffK8sManifest,
  MAX_K8S_MANIFEST_BYTES,
  MAX_K8S_MULTI_DOCS,
  type K8sDiffResponse,
  type K8sManifestDiffDocDto,
} from '@/api/k8sExtended';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import { isAbortError, k8sDiffActionLabel, truncateDigest } from '@/utils/format';

const SAMPLE_YAML = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web-app
  namespace: default
spec:
  replicas: 2
  template:
    spec:
      containers:
        - name: web
          image: nginx:1.27-alpine`;

const props = withDefaults(
  defineProps<{
    open: boolean;
    defaultNamespace?: string;
    clusterId?: string;
    clusters?: ClusterSummaryDto[];
    requireFourEyes?: boolean;
  }>(),
  {
    defaultNamespace: 'default',
    clusterId: 'all',
    clusters: () => [],
    requireFourEyes: false,
  },
);

const emit = defineEmits<{
  close: [];
  applied: [];
}>();

const app = useAppStore();
const auth = useAuthStore();
const uid = useId();
const titleId = `k8s-apply-title-${uid}`;
const clusterSelectId = `k8s-apply-cls-${uid}`;
const nsInputId = `k8s-apply-ns-${uid}`;
const manifestId = `k8s-apply-yaml-${uid}`;
const approvalInputId = `k8s-apply-apr-${uid}`;
const approvalErrId = `k8s-apply-apr-err-${uid}`;

const closeBtnRef = ref<HTMLButtonElement | null>(null);
const targetClusterId = ref('');
const namespace = ref('default');
const manifest = ref(SAMPLE_YAML);
const approvalRequestId = ref('');
const diffResult = ref<K8sDiffResponse | null>(null);
const diffFingerprint = ref('');
const expandedDiffDocs = ref<Record<string, boolean>>({});
const helperExpanded = ref(false);
const helperSha256 = ref<string | null>(null);
const copiedField = ref<'json' | 'sha' | null>(null);

const diffing = ref(false);
const submitting = ref(false);
const errorMessage = ref<string | null>(null);

let diffController: AbortController | null = null;
let copyTimer: ReturnType<typeof setTimeout> | null = null;
let awaitingStepUp = false;
let previousFocused: HTMLElement | null = null;

const k8sClusters = computed(() =>
  props.clusters.filter((c) => c.kind === 'kubernetes'),
);

function pickDefaultClusterId(): string {
  if (props.clusterId && props.clusterId !== 'all') {
    return props.clusterId;
  }
  const healthy = k8sClusters.value.find((c) => c.status === 'healthy');
  return healthy?.id ?? k8sClusters.value[0]?.id ?? '';
}

const docCount = computed(() => {
  const trimmed = manifest.value.trim();
  if (!trimmed) return 0;
  if (trimmed.startsWith('[')) {
    try {
      const arr = JSON.parse(trimmed) as unknown;
      return Array.isArray(arr) ? arr.length : 1;
    } catch {
      return 1;
    }
  }
  if (trimmed.startsWith('{')) return 1;
  return trimmed.split(/^\s*---\s*$/m).filter((c) => c.trim().length > 0).length;
});

const yamlError = computed(() => {
  if (!manifest.value.trim()) return 'YAML or JSON manifest is required.';
  const bytes = new TextEncoder().encode(manifest.value).length;
  if (bytes > MAX_K8S_MANIFEST_BYTES) {
    return `Manifest exceeds 256 KiB limit (${bytes} bytes).`;
  }
  if (docCount.value > MAX_K8S_MULTI_DOCS) {
    return `Multi-document stream exceeds ${MAX_K8S_MULTI_DOCS} documents (${docCount.value} found).`;
  }
  return null;
});

const currentFingerprint = computed(
  () => `${targetClusterId.value}|${namespace.value.trim()}|${manifest.value}`,
);

const isDiffFresh = computed(
  () => Boolean(diffResult.value) && diffFingerprint.value === currentFingerprint.value,
);

const isPrivileged = computed(
  () =>
    Boolean(isDiffFresh.value && diffResult.value?.has_privileged_namespace_or_cluster_scope) ||
    detectPrivilegedK8sYaml(manifest.value, namespace.value),
);

const approvalError = computed(() =>
  isPrivileged.value ? validateOptionalApprovalUuid(approvalRequestId.value) : null,
);

const approvalHelper = computed(() => {
  if (!isPrivileged.value || !manifest.value.trim()) return null;
  return buildK8sApplyApprovalHelper({
    cluster_id: targetClusterId.value || null,
    manifest: manifest.value,
    namespace: namespace.value.trim() || undefined,
  });
});

watch(
  () => approvalHelper.value?.canonical_json,
  async (jsonStr) => {
    if (!jsonStr) {
      helperSha256.value = null;
      return;
    }
    helperSha256.value = await computeCanonicalSha256Hex(JSON.parse(jsonStr) as Record<string, unknown>);
  },
);

function docKey(doc: K8sManifestDiffDocDto, idx: number): string {
  return `${idx}:${doc.kind}:${doc.namespace ?? '_cluster'}:${doc.name}`;
}

function diffBadgeClass(action: string): string {
  const norm = action.trim().toLowerCase();
  if (norm === 'create') return 'badge-agent';
  if (norm === 'update' || norm === 'configure') return 'badge-amber';
  return 'badge-neutral';
}

function toggleDocPreview(key: string): void {
  expandedDiffDocs.value = {
    ...expandedDiffDocs.value,
    [key]: !expandedDiffDocs.value[key],
  };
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

function handleClose(): void {
  if (submitting.value || diffing.value) return;
  diffController?.abort();
  emit('close');
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open && !submitting.value && !diffing.value && !app.stepUpPrompt) {
    event.preventDefault();
    handleClose();
  }
}

watch(
  () => props.open,
  async (isOpen) => {
    if (isOpen) {
      previousFocused =
        document.activeElement instanceof HTMLElement ? document.activeElement : null;
      targetClusterId.value = pickDefaultClusterId();
      namespace.value =
        props.defaultNamespace && props.defaultNamespace !== 'all'
          ? props.defaultNamespace
          : 'default';
      approvalRequestId.value = '';
      diffResult.value = null;
      diffFingerprint.value = '';
      expandedDiffDocs.value = {};
      helperExpanded.value = false;
      errorMessage.value = null;
      window.addEventListener('keydown', onKeydown);
      await nextTick();
      closeBtnRef.value?.focus();
    } else {
      diffController?.abort();
      window.removeEventListener('keydown', onKeydown);
      if (awaitingStepUp) {
        awaitingStepUp = false;
        app.cancelStepUp();
      }
      previousFocused?.focus();
      previousFocused = null;
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  diffController?.abort();
  if (copyTimer) clearTimeout(copyTimer);
  window.removeEventListener('keydown', onKeydown);
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
});

async function runDryRunDiff(): Promise<void> {
  if (yamlError.value || diffing.value || submitting.value) return;
  diffController?.abort();
  const reqCtrl = new AbortController();
  diffController = reqCtrl;
  diffing.value = true;
  errorMessage.value = null;
  const fp = currentFingerprint.value;
  try {
    const res = await diffK8sManifest(
      {
        manifest: manifest.value,
        namespace: namespace.value.trim() || 'default',
        cluster_id: targetClusterId.value || undefined,
      },
      reqCtrl.signal,
    );
    if (reqCtrl.signal.aborted) return;
    diffResult.value = res.data;
    diffFingerprint.value = fp;
  } catch (err) {
    if (isAbortError(err) || reqCtrl.signal.aborted) return;
    errorMessage.value = err instanceof Error ? err.message : 'Dry-run diff failed.';
  } finally {
    if (diffController === reqCtrl) {
      diffing.value = false;
    }
  }
}

async function submitApply(): Promise<void> {
  if (yamlError.value || approvalError.value || submitting.value || diffing.value) return;
  if (isPrivileged.value && !auth.isAdmin) {
    errorMessage.value =
      'Admin role is required to apply manifests targeting kube-system or cluster-scoped resources.';
    return;
  }

  submitting.value = true;
  errorMessage.value = null;
  const cleanNs = namespace.value.trim() || 'default';
  const cleanCluster = targetClusterId.value || undefined;
  const cleanApproval =
    isPrivileged.value && approvalRequestId.value.trim()
      ? approvalRequestId.value.trim()
      : undefined;

  try {
    let stepUpToken: string | undefined;
    if (isPrivileged.value) {
      const targetCid = cleanCluster ?? '00000000-0000-0000-0000-000000000000';
      awaitingStepUp = true;
      try {
        const token = await app.requestStepUp({
          actionSummary: 'Apply Privileged / Cluster-Scoped Kubernetes Manifest',
          resourceId: targetCid,
          action: 'k8s.kube_system_mutate',
          targetId: targetCid,
        });
        if (!token) {
          errorMessage.value = 'Step-up TOTP verification was cancelled.';
          return;
        }
        stepUpToken = token;
      } finally {
        awaitingStepUp = false;
      }
    }

    await applyK8sManifest(
      {
        manifest: manifest.value,
        namespace: cleanNs,
        cluster_id: cleanCluster,
      },
      stepUpToken,
      cleanApproval,
    );
    emit('applied');
    emit('close');
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to apply Kubernetes manifest.';
  } finally {
    submitting.value = false;
  }
}
</script>

<template>
  <Teleport to="body">
    <div v-if="open" class="modal-backdrop" @click.self="handleClose">
      <section class="modal-dialog apply-dialog" role="dialog" aria-modal="true" :aria-labelledby="titleId">
        <header class="modal-head">
          <div>
            <h2 :id="titleId" class="modal-title">Deploy Kubernetes Manifest (Multi-Doc SSA)</h2>
            <p class="modal-sub">
              Supports up to 16 YAML documents separated by <code>---</code> with server-side dry-run diff and Pod Security enforcement.
            </p>
          </div>
          <button
            ref="closeBtnRef"
            type="button"
            class="btn btn-ghost btn-xs"
            aria-label="Close modal"
            :disabled="submitting || diffing"
            @click="handleClose"
          >
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div v-if="errorMessage" class="alert-banner modal-alert" role="alert">
          <BaseIcon name="alert-circle" :size="16" />
          <span class="err-copy">{{ errorMessage }}</span>
        </div>

        <form class="apply-form" data-testid="k8s-apply-form" @submit.prevent="submitApply">
          <div class="form-grid-2">
            <div v-if="k8sClusters.length > 0" class="field-group">
              <label :for="clusterSelectId" class="field-label">Target Cluster</label>
              <select
                :id="clusterSelectId"
                v-model="targetClusterId"
                data-testid="k8s-apply-cluster-select"
                class="select select-sm"
                :disabled="submitting || diffing"
              >
                <option v-for="c in k8sClusters" :key="c.id" :value="c.id">{{ c.name }}</option>
              </select>
            </div>

            <div class="field-group">
              <label :for="nsInputId" class="field-label">Default Namespace</label>
              <input
                :id="nsInputId"
                v-model="namespace"
                data-testid="k8s-apply-ns-input"
                type="text"
                class="input input-sm font-mono"
                :disabled="submitting || diffing"
                required
              />
            </div>
          </div>

          <div class="field-group">
            <div class="label-row">
              <label :for="manifestId" class="field-label">YAML or JSON Multi-Document Stream</label>
              <span class="helper-copy font-mono">{{ docCount }} / {{ MAX_K8S_MULTI_DOCS }} docs</span>
            </div>
            <textarea
              :id="manifestId"
              v-model="manifest"
              data-testid="k8s-apply-yaml-input"
              rows="10"
              class="input yaml-area font-mono"
              :disabled="submitting || diffing"
              required
            />
            <span v-if="yamlError" class="field-err">{{ yamlError }}</span>
          </div>

          <div v-if="diffResult" class="diff-panel" data-testid="k8s-diff-panel">
            <div class="diff-head">
              <span class="font-semibold">Dry-Run Diff Plan ({{ diffResult.documents.length }} resources)</span>
              <span v-if="!isDiffFresh" class="badge badge-amber">Edited since preview</span>
            </div>
            <div class="diff-doc-list">
              <div
                v-for="(doc, idx) in diffResult.documents"
                :key="docKey(doc, idx)"
                class="diff-doc-item"
              >
                <div class="diff-doc-row">
                  <div class="diff-doc-meta">
                    <span class="badge font-mono" :class="diffBadgeClass(doc.action)">
                      {{ k8sDiffActionLabel(doc.action) }}
                    </span>
                    <span class="font-semibold">{{ doc.kind }}</span>
                    <span class="font-mono">{{ doc.namespace ? `${doc.namespace}/` : '' }}{{ doc.name }}</span>
                    <span v-if="doc.cluster_scoped" class="badge badge-neutral">Cluster-Scoped</span>
                  </div>
                  <button
                    type="button"
                    class="btn btn-ghost btn-xs"
                    @click="toggleDocPreview(docKey(doc, idx))"
                  >
                    {{ expandedDiffDocs[docKey(doc, idx)] ? 'Hide JSON' : 'Inspect Diff' }}
                  </button>
                </div>
                <div v-if="expandedDiffDocs[docKey(doc, idx)]" class="diff-json-grid">
                  <div class="diff-pane">
                    <span class="diff-pane-title font-mono">Live (Before)</span>
                    <pre class="diff-pre font-mono">{{ doc.before ? JSON.stringify(doc.before, null, 2) : 'Resource does not exist' }}</pre>
                  </div>
                  <div class="diff-pane">
                    <span class="diff-pane-title font-mono">Dry-Run (After)</span>
                    <pre class="diff-pre font-mono">{{ JSON.stringify(doc.after, null, 2) }}</pre>
                  </div>
                </div>
              </div>
            </div>
          </div>

          <div
            v-if="isPrivileged"
            class="warn-banner"
            data-testid="k8s-privileged-warning"
            role="status"
          >
            <BaseIcon name="shield" :size="16" />
            <div class="gate-copy">
              <strong>Privileged Scope Gate (`kube-system` or Cluster-Scoped)</strong>
              <p>
                Applying this manifest requires <strong>Admin</strong> role, <strong>30s Step-Up TOTP</strong>
                (<code>k8s.kube_system_mutate</code>), and optional 4-Eyes <code>X-Approval-Request-Id</code>
                (action <code>k8s.kube_system.mutate</code>).
              </p>
            </div>
          </div>

          <div v-if="isPrivileged" class="four-eyes-box">
            <div class="field-group">
              <label :for="approvalInputId" class="field-label">
                4-Eyes Approval Request ID (X-Approval-Request-Id{{ requireFourEyes ? ' — Required by Policy' : ' — Optional UUID' }})
              </label>
              <input
                :id="approvalInputId"
                v-model="approvalRequestId"
                data-testid="k8s-apply-approval-input"
                type="text"
                class="input input-sm font-mono"
                placeholder="01935a7b-4f10-7000-8000-000000000088"
                autocomplete="off"
                :disabled="submitting"
                :aria-invalid="Boolean(approvalError)"
                :aria-describedby="approvalError ? approvalErrId : undefined"
              />
              <span v-if="approvalError" :id="approvalErrId" class="field-err">{{ approvalError }}</span>
            </div>

            <div v-if="approvalHelper" class="helper-wrap">
              <button
                type="button"
                class="btn btn-ghost btn-xs"
                @click="helperExpanded = !helperExpanded"
              >
                {{ helperExpanded ? 'Hide' : 'Show' }} Canonical 4-Eyes Payload Helper
              </button>
              <div v-if="helperExpanded" class="helper-payload">
                <div class="helper-row">
                  <span>Action: <code>{{ approvalHelper.action_kind }}</code></span>
                  <span>Target: <code>{{ approvalHelper.target_id }}</code></span>
                </div>
                <pre class="helper-json font-mono">{{ approvalHelper.canonical_json }}</pre>
                <div class="helper-actions">
                  <button type="button" class="btn btn-secondary btn-xs" @click="copyHelperText('json', approvalHelper.canonical_json)">
                    {{ copiedField === 'json' ? 'Copied JSON' : 'Copy Canonical JSON' }}
                  </button>
                  <button
                    v-if="helperSha256"
                    type="button"
                    class="btn btn-secondary btn-xs"
                    @click="copyHelperText('sha', helperSha256)"
                  >
                    {{ copiedField === 'sha' ? 'Copied SHA-256' : `Copy SHA-256 (${truncateDigest(helperSha256, 10)})` }}
                  </button>
                </div>
              </div>
            </div>
          </div>

          <div class="modal-actions">
            <button type="button" class="btn btn-secondary" :disabled="submitting || diffing" @click="handleClose">
              Cancel
            </button>
            <button
              type="button"
              class="btn btn-secondary"
              data-testid="k8s-diff-btn"
              :disabled="submitting || diffing || Boolean(yamlError)"
              @click="runDryRunDiff"
            >
              <span v-if="diffing" class="spinner" aria-hidden="true" />
              <span>Preview Dry-Run Diff</span>
            </button>
            <button
              type="submit"
              class="btn btn-primary"
              data-testid="k8s-apply-submit-btn"
              :disabled="submitting || diffing || Boolean(yamlError) || Boolean(approvalError) || (isPrivileged && !auth.isAdmin)"
            >
              <span v-if="submitting" class="spinner" aria-hidden="true" />
              <span>{{ submitting ? 'Applying...' : 'Apply Manifest' }}</span>
            </button>
          </div>
        </form>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.apply-dialog { width: min(760px, 96vw); }
.modal-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 8px; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.modal-sub { margin-top: 3px; font-size: var(--text-caption); color: var(--text-muted); }
.modal-alert { margin-top: 10px; }
.err-copy { flex: 1; }
.apply-form { margin-top: 12px; display: flex; flex-direction: column; gap: 12px; }
.form-grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 10px; }
.label-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.helper-copy { font-size: 11px; color: var(--text-muted); }
.yaml-area { height: auto; min-height: 170px; padding: 10px; font-size: 12px; line-height: 1.45; resize: vertical; }
.field-err { font-size: var(--text-caption); color: var(--color-status-offline); }
.diff-panel {
  padding: 10px 12px;
  border-radius: var(--rounded-md);
  background-color: var(--bg-surface);
  border: 1px solid var(--color-border-strong);
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.diff-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; font-size: var(--text-caption); }
.diff-doc-list { display: flex; flex-direction: column; gap: 6px; }
.diff-doc-item {
  padding: 8px 10px;
  border-radius: var(--rounded-sm);
  background-color: var(--bg-card);
  border: 1px solid var(--color-border-subtle);
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.diff-doc-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.diff-doc-meta { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; font-size: var(--text-caption); }
.diff-json-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; }
.diff-pane { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.diff-pane-title { font-size: 11px; color: var(--text-muted); }
.diff-pre {
  margin: 0;
  padding: 8px;
  border-radius: var(--rounded-sm);
  background-color: var(--bg-terminal);
  border: 1px solid var(--color-border-subtle);
  font-size: 11px;
  max-height: 200px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-word;
}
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
.four-eyes-box { display: flex; flex-direction: column; gap: 8px; }
.helper-wrap { display: flex; flex-direction: column; align-items: flex-start; gap: 6px; }
.helper-payload {
  width: 100%;
  padding: 8px 10px;
  border-radius: var(--rounded-sm);
  background-color: var(--bg-terminal);
  border: 1px solid var(--color-border-subtle);
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.helper-row { display: flex; flex-wrap: wrap; gap: 12px; font-size: 11px; color: var(--text-secondary); }
.helper-json { margin: 0; font-size: 11px; white-space: pre-wrap; word-break: break-all; }
.helper-actions { display: flex; gap: 6px; flex-wrap: wrap; }
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
@media (max-width: 767.98px) {
  .diff-json-grid { grid-template-columns: 1fr; }
}
</style>
