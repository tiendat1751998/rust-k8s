<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import { APPROVAL_UUID_REGEX } from '@/api/approvals';
import { ApiError } from '@/api/client';
import { DIFF_LINE_KIND, computeUnifiedLineDiff, sha256HexBytes } from '@/api/hostFiles';
import {
  ACTION_HOST_NGINX_MUTATE,
  MAX_NGINX_VHOST_BYTES,
  NGINX_LAYOUT,
  applyHostNginxVhost,
  buildNginxApplyApprovalPayload,
  extractNginxTestFailure,
  readHostNginxVhost,
  validateNginxVhostForLayoutClient,
  type HostNginxVhostContentDto,
  type NginxConfigTestFailedDetails,
  type NginxVhostApplyResponse,
  type NginxVhostLayout,
  type NginxVhostSummaryDto,
} from '@/api/sysops';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import HostCertbotModal from '@/components/hosts/sysops/HostCertbotModal.vue';
import HostNginxWizardForm, { type CertOverridePayload } from '@/components/hosts/sysops/HostNginxWizardForm.vue';
import type { IssueNginxTlsCertResult } from '@/api/sysops';
import { formatBytes, isAbortError, truncateDigest } from '@/utils/format';

const EDITOR_VIEW = { EDIT: 'edit', DIFF: 'diff' } as const;
type EditorView = (typeof EDITOR_VIEW)[keyof typeof EDITOR_VIEW];
const NGINX_EDITOR_MODE = { WIZARD: 'wizard', RAW: 'raw' } as const;
type NginxEditorMode = (typeof NGINX_EDITOR_MODE)[keyof typeof NGINX_EDITOR_MODE];

const DEFAULT_VHOST_TEMPLATE =
  'server {\n    listen 80;\n    server_name example.com;\n\n    location / {\n        return 200 "ok\\n";\n    }\n}\n';

const props = defineProps<{
  open: boolean;
  nodeId: string;
  hostname: string;
  defaultLayout: NginxVhostLayout;
  editingVhost: NginxVhostSummaryDto | null;
}>();

const emit = defineEmits<{
  close: [];
  saved: [res: NginxVhostApplyResponse];
}>();

const app = useAppStore();
const auth = useAuthStore();
const uid = useId();
const titleId = `ngx-ed-title-${uid}`;
const nameId = `ngx-ed-name-${uid}`;
const layoutId = `ngx-ed-layout-${uid}`;
const enabledId = `ngx-ed-en-${uid}`;

const loading = ref(false);
const saving = ref(false);
const loadError = ref<string | null>(null);
const saveError = ref<string | null>(null);
const conflictMessage = ref<string | null>(null);
const testFailed = ref<NginxConfigTestFailedDetails | null>(null);

const loadedVhost = ref<HostNginxVhostContentDto | null>(null);
const draftName = ref('');
const draftLayout = ref<NginxVhostLayout>(NGINX_LAYOUT.CONF_D);
const draftEnabled = ref(true);
const originalContent = ref('');
const draftContent = ref('');
const draftSha256 = ref<string | null>(null);
const activeView = ref<EditorView>(EDITOR_VIEW.EDIT);
const editorMode = ref<NginxEditorMode>(NGINX_EDITOR_MODE.WIZARD);
const certbotOpen = ref(false);
const certbotInitialDomain = ref('');
const certOverride = ref<CertOverridePayload | null>(null);
const approvalRequestId = ref('');
const gutterRef = ref<HTMLPreElement | null>(null);

let loadController: AbortController | null = null;
let saveController: AbortController | null = null;
let shaEpoch = 0;
let awaitingStepUp = false;

const isEditing = computed(() => Boolean(props.editingVhost));
const lineCount = computed(() => Math.max(1, draftContent.value.split('\n').length));
const lineNumbersText = computed(() => Array.from({ length: lineCount.value }, (_, i) => String(i + 1)).join('\n'));
const draftByteLength = computed(() => new TextEncoder().encode(draftContent.value).byteLength);
const exceedsLimit = computed(() => draftByteLength.value > MAX_NGINX_VHOST_BYTES);
const nameError = computed(() => validateNginxVhostForLayoutClient(draftName.value, draftLayout.value));
const diffSummary = computed(() => computeUnifiedLineDiff(originalContent.value, draftContent.value));

const approvalPayload = computed<Record<string, unknown> | null>(() => {
  if (!props.nodeId || nameError.value || !draftContent.value || exceedsLimit.value || !draftSha256.value) return null;
  return buildNginxApplyApprovalPayload(props.nodeId, {
    name: draftName.value.trim(),
    layout: draftLayout.value,
    enabled: draftEnabled.value,
    contentSha256: draftSha256.value,
    expectedSha256: loadedVhost.value?.sha256 ?? null,
  });
});

const canSave = computed(() => {
  if (loading.value || saving.value || Boolean(nameError.value) || draftContent.value.length === 0 || exceedsLimit.value) {
    return false;
  }
  if (isEditing.value && !loadedVhost.value) return false;
  return auth.canBypassFourEyes || APPROVAL_UUID_REGEX.test(approvalRequestId.value.trim());
});

function syncGutterScroll(event: Event): void {
  const ta = event.target as HTMLTextAreaElement | null;
  if (ta && gutterRef.value) gutterRef.value.scrollTop = ta.scrollTop;
}

function cancelStepUpIfWaiting(): void {
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
}

function abortAll(): void {
  loadController?.abort();
  loadController = null;
  saveController?.abort();
  saveController = null;
  loading.value = false;
  saving.value = false;
  cancelStepUpIfWaiting();
}

async function refreshDraftSha(): Promise<void> {
  const myEpoch = ++shaEpoch;
  if (!draftContent.value) {
    draftSha256.value = null;
    return;
  }
  const digest = await sha256HexBytes(draftContent.value);
  if (myEpoch === shaEpoch) draftSha256.value = digest;
}

async function loadExistingVhost(): Promise<void> {
  if (!props.open || !props.nodeId || !props.editingVhost) return;
  loadController?.abort();
  const ctrl = new AbortController();
  loadController = ctrl;
  const target = props.editingVhost;
  loading.value = true;
  loadError.value = null;
  saveError.value = null;
  conflictMessage.value = null;
  testFailed.value = null;
  approvalRequestId.value = '';
  try {
    const res = await readHostNginxVhost(props.nodeId, target.layout, target.name, ctrl.signal);
    if (loadController !== ctrl || ctrl.signal.aborted) return;
    loadedVhost.value = res.data;
    draftName.value = res.data.name;
    draftLayout.value = res.data.layout;
    draftEnabled.value = res.data.enabled;
    originalContent.value = res.data.content;
    draftContent.value = res.data.content;
    activeView.value = EDITOR_VIEW.EDIT;
    await refreshDraftSha();
  } catch (err) {
    if (isAbortError(err) || loadController !== ctrl) return;
    loadedVhost.value = null;
    loadError.value = err instanceof Error ? err.message : 'Failed to load Nginx vhost configuration.';
  } finally {
    if (loadController === ctrl) {
      loadController = null;
      loading.value = false;
    }
  }
}

async function handleSave(): Promise<void> {
  if (!canSave.value || !props.nodeId) return;
  saveController?.abort();
  const ctrl = new AbortController();
  saveController = ctrl;
  saving.value = true;
  saveError.value = null;
  conflictMessage.value = null;
  testFailed.value = null;
  const targetName = draftName.value.trim();

  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await app.requestStepUp({
        actionSummary: `Apply Nginx vhost ${targetName} on ${props.hostname}`,
        resourceId: props.nodeId,
        action: ACTION_HOST_NGINX_MUTATE,
        targetId: props.nodeId,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken || ctrl.signal.aborted) return;

    const res = await applyHostNginxVhost(
      props.nodeId,
      {
        name: targetName,
        layout: draftLayout.value,
        content: draftContent.value,
        enabled: draftEnabled.value,
        expected_sha256: loadedVhost.value?.sha256 ?? null,
      },
      { stepUpToken, approvalRequestId: approvalRequestId.value.trim() || undefined, signal: ctrl.signal },
    );
    if (saveController !== ctrl || ctrl.signal.aborted) return;
    originalContent.value = draftContent.value;
    if (loadedVhost.value) {
      loadedVhost.value = {
        ...loadedVhost.value,
        sha256: res.data.applied.sha256,
        enabled: res.data.applied.enabled,
        size_bytes: res.data.applied.bytes_written,
      };
    }
    approvalRequestId.value = '';
    emit('saved', res.data);
  } catch (err) {
    if (isAbortError(err) || saveController !== ctrl) return;
    const ngxErr = extractNginxTestFailure(err);
    if (ngxErr) {
      testFailed.value = ngxErr;
    } else if (err instanceof ApiError && (err.status === 409 || err.code === 'CONFLICT')) {
      conflictMessage.value = err.message || 'Vhost changed concurrently on host (SHA-256 mismatch). Reload latest before applying.';
    } else {
      saveError.value = err instanceof Error ? err.message : 'Failed to apply Nginx vhost.';
    }
  } finally {
    if (saveController === ctrl) {
      saveController = null;
      saving.value = false;
    }
  }
}

function handleOpenCertbot(domain: string): void {
  certbotInitialDomain.value = domain;
  certbotOpen.value = true;
}

function handleCertbotIssued(result: IssueNginxTlsCertResult): void {
  certOverride.value = {
    certPath: result.cert_path,
    keyPath: result.key_path,
    domain: result.domain,
  };
  certbotOpen.value = false;
}

function handleWizardSwitchToRaw(payload: {
  name: string;
  layout: NginxVhostLayout;
  content: string;
  enabled: boolean;
}): void {
  draftName.value = payload.name;
  draftLayout.value = payload.layout;
  draftContent.value = payload.content;
  draftEnabled.value = payload.enabled;
  activeView.value = EDITOR_VIEW.EDIT;
  editorMode.value = NGINX_EDITOR_MODE.RAW;
  void refreshDraftSha();
}

function handleClose(): void {
  if (saving.value || certbotOpen.value) return;
  abortAll();
  emit('close');
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open && !saving.value && !certbotOpen.value && !app.stepUpPrompt) {
    event.preventDefault();
    handleClose();
  }
}

watch(draftContent, () => { void refreshDraftSha(); });
watch(
  () => [props.open, props.nodeId, props.editingVhost?.name ?? '', props.editingVhost?.layout ?? ''] as const,
  ([isOpen]) => {
    if (isOpen) {
      loadError.value = null;
      saveError.value = null;
      conflictMessage.value = null;
      testFailed.value = null;
      approvalRequestId.value = '';
      activeView.value = EDITOR_VIEW.EDIT;
      certbotOpen.value = false;
      certOverride.value = null;
      window.addEventListener('keydown', onKeydown);
      if (props.editingVhost) {
        editorMode.value = NGINX_EDITOR_MODE.RAW;
        loadedVhost.value = null;
        void loadExistingVhost();
      } else {
        editorMode.value = NGINX_EDITOR_MODE.WIZARD;
        loadedVhost.value = null;
        draftLayout.value = props.defaultLayout;
        draftName.value = props.defaultLayout === NGINX_LAYOUT.CONF_D ? 'app.conf' : 'app';
        draftEnabled.value = true;
        originalContent.value = '';
        draftContent.value = DEFAULT_VHOST_TEMPLATE;
        void refreshDraftSha();
      }
    } else {
      window.removeEventListener('keydown', onKeydown);
      certbotOpen.value = false;
      abortAll();
    }
  },
  { immediate: true },
);
watch(() => auth.workspaceId, () => { abortAll(); });
onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown);
  abortAll();
});
</script>

<template>
  <Teleport to="body">
    <div v-if="open" class="modal-backdrop z-100" data-testid="nginx-vhost-modal" @click.self="handleClose">
      <section class="modal-dialog ngx-dialog" role="dialog" aria-modal="true" :aria-labelledby="titleId">
        <header class="modal-head">
          <div class="head-meta">
            <h2 :id="titleId" class="modal-title font-mono">{{ isEditing ? `Edit Nginx Vhost · ${editingVhost?.name}` : 'New Nginx Vhost' }}</h2>
            <div class="sub-row font-mono">
              <span>{{ hostname }}</span>
              <template v-if="loadedVhost">
                <span>· {{ loadedVhost.path }}</span><span>· sha:{{ truncateDigest(loadedVhost.sha256, 12) }}</span>
                <CopyButton :value="loadedVhost.sha256" size="xs" aria-label="Copy vhost SHA-256" />
              </template>
            </div>
          </div>
          <button type="button" class="btn btn-ghost icon-btn" data-testid="nginx-editor-close-btn" aria-label="Close Nginx vhost editor" :disabled="saving" @click="handleClose">
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div v-if="!isEditing" class="mode-switcher-bar">
          <div class="segmented-control" role="tablist" aria-label="Nginx vhost creation mode">
            <button
              type="button"
              role="tab"
              class="segmented-btn"
              :class="{ 'is-active': editorMode === NGINX_EDITOR_MODE.WIZARD }"
              :aria-selected="editorMode === NGINX_EDITOR_MODE.WIZARD"
              data-testid="nginx-mode-wizard-tab"
              @click="editorMode = NGINX_EDITOR_MODE.WIZARD"
            >
              Reverse Proxy Wizard
            </button>
            <button
              type="button"
              role="tab"
              class="segmented-btn"
              :class="{ 'is-active': editorMode === NGINX_EDITOR_MODE.RAW }"
              :aria-selected="editorMode === NGINX_EDITOR_MODE.RAW"
              data-testid="nginx-mode-raw-tab"
              @click="editorMode = NGINX_EDITOR_MODE.RAW"
            >
              Raw Config
            </button>
          </div>
        </div>

        <HostNginxWizardForm
          v-if="!isEditing && editorMode === NGINX_EDITOR_MODE.WIZARD"
          :node-id="nodeId"
          :hostname="hostname"
          :default-layout="defaultLayout"
          :cert-override="certOverride"
          @saved="emit('saved', $event)"
          @open-certbot="handleOpenCertbot"
          @switch-to-raw="handleWizardSwitchToRaw"
          @cancel="handleClose"
        />

        <template v-else>
          <div v-if="loadError" class="alert-banner" role="alert">
            <BaseIcon name="alert-circle" :size="15" /><span class="flex-1">{{ loadError }}</span>
            <button type="button" class="btn btn-secondary btn-xs" @click="loadExistingVhost">Retry</button>
          </div>

          <div v-if="conflictMessage" class="conflict-banner" role="alert" data-testid="nginx-editor-conflict-banner">
            <BaseIcon name="alert-triangle" :size="16" />
            <div class="conflict-copy"><strong>Optimistic Lock Conflict (409)</strong><span>{{ conflictMessage }}</span></div>
            <button v-if="isEditing" type="button" class="btn btn-secondary btn-xs" data-testid="nginx-editor-reload-btn" :disabled="loading || saving" @click="loadExistingVhost">
              <BaseIcon name="refresh" :size="13" /><span>Reload Latest</span>
            </button>
          </div>

          <div v-if="testFailed" class="test-fail-box" role="alert" data-testid="nginx-test-failed-banner">
            <div class="test-fail-head">
              <BaseIcon name="lucide:shield-alert" :size="16" />
              <strong>{{ testFailed.rolled_back ? `422 nginx -t Failed (exit ${testFailed.exit_code}) — Auto-Rolled Back Safely` : `CRITICAL: nginx -t Failed (exit ${testFailed.exit_code}) & Automatic Rollback Failed` }}</strong>
            </div>
            <pre class="test-fail-stderr font-mono">{{ testFailed.nginx_test_stderr }}</pre>
            <p v-if="testFailed.restore_error" class="sub-copy font-mono">Restore Error: {{ testFailed.restore_error }}</p>
          </div>

          <div v-if="saveError" class="alert-banner" role="alert" data-testid="nginx-editor-error">
            <BaseIcon name="alert-circle" :size="15" /><span>{{ saveError }}</span>
          </div>

          <div v-if="loading" class="editor-skeleton" aria-busy="true">
            <USkeleton class="h-10 w-full" /><USkeleton class="h-56 w-full" />
          </div>

          <template v-else-if="!isEditing || loadedVhost">
            <div class="meta-form-row">
              <div class="field-group">
                <label :for="nameId" class="field-label">Vhost Filename</label>
                <input :id="nameId" v-model="draftName" type="text" class="input input-sm font-mono" data-testid="nginx-vhost-name-input" :disabled="saving || isEditing" placeholder="app.conf" />
                <span v-if="nameError" class="field-err">{{ nameError }}</span>
              </div>
              <div class="field-group">
                <label :for="layoutId" class="field-label">Directory Layout</label>
                <select :id="layoutId" v-model="draftLayout" class="select select-sm font-mono" data-testid="nginx-vhost-layout-select" :disabled="saving || isEditing">
                  <option :value="NGINX_LAYOUT.SITES_AVAILABLE">sites-available / sites-enabled</option>
                  <option :value="NGINX_LAYOUT.CONF_D">conf.d (*.conf)</option>
                </select>
              </div>
              <div class="field-group toggle-col">
                <label :for="enabledId" class="enable-toggle">
                  <input :id="enabledId" v-model="draftEnabled" type="checkbox" class="ui-switch" data-testid="nginx-vhost-enabled-toggle" :disabled="saving" />
                  <span>{{ draftEnabled ? 'Enabled (active)' : 'Disabled' }}</span>
                </label>
              </div>
            </div>

            <div class="editor-toolbar">
              <div class="segmented-control" role="tablist" aria-label="Nginx editor view">
                <button type="button" role="tab" class="segmented-btn" :class="{ 'is-active': activeView === EDITOR_VIEW.EDIT }" :aria-selected="activeView === EDITOR_VIEW.EDIT" data-testid="nginx-editor-tab-edit" @click="activeView = EDITOR_VIEW.EDIT">Config Editor</button>
                <button type="button" role="tab" class="segmented-btn" :class="{ 'is-active': activeView === EDITOR_VIEW.DIFF }" :aria-selected="activeView === EDITOR_VIEW.DIFF" data-testid="nginx-editor-tab-diff" @click="activeView = EDITOR_VIEW.DIFF">Diff Preview (+{{ diffSummary.added }} / -{{ diffSummary.removed }})</button>
              </div>
              <span class="sub-copy font-mono" :class="{ 'text-danger': exceedsLimit }">{{ formatBytes(draftByteLength) }} / {{ formatBytes(MAX_NGINX_VHOST_BYTES) }} · {{ lineCount }} lines</span>
            </div>

            <div v-if="activeView === EDITOR_VIEW.EDIT" class="code-editor-shell">
              <pre ref="gutterRef" class="line-gutter font-mono" aria-hidden="true">{{ lineNumbersText }}</pre>
              <textarea v-model="draftContent" class="code-textarea font-mono" data-testid="nginx-editor-textarea" spellcheck="false" wrap="off" :disabled="saving" aria-label="Nginx virtual host configuration" @scroll="syncGutterScroll" />
            </div>

            <div v-else class="diff-view font-mono" data-testid="nginx-editor-diff-view">
              <div v-if="diffSummary.added === 0 && diffSummary.removed === 0" class="diff-empty">No unsaved modifications compared to the active host config.</div>
              <div v-for="(line, idx) in diffSummary.lines" :key="idx" class="diff-row" :class="{ 'diff-add': line.kind === DIFF_LINE_KIND.ADD, 'diff-rem': line.kind === DIFF_LINE_KIND.REMOVE }">
                <span class="diff-ln">{{ line.oldLine ?? '' }}</span><span class="diff-ln">{{ line.newLine ?? '' }}</span>
                <span class="diff-code">{{ line.kind === DIFF_LINE_KIND.ADD ? '+' : line.kind === DIFF_LINE_KIND.REMOVE ? '-' : ' ' }}{{ line.text }}</span>
              </div>
            </div>

            <FourEyesApprovalBar v-model="approvalRequestId" :action-kind="ACTION_HOST_NGINX_MUTATE" :target-id="nodeId" :target-label="`${hostname}:${draftName || 'vhost'}`" :payload="approvalPayload" :mandatory="true" :reason="`Apply Nginx vhost ${draftName} on ${hostname}`" input-test-id="nginx-editor-approval-input" queue-btn-test-id="nginx-editor-queue-approval-btn" :disabled="saving" />

            <footer class="modal-actions">
              <button type="button" class="btn btn-secondary" :disabled="saving" @click="handleClose">Cancel</button>
              <button type="button" class="btn btn-primary" data-testid="nginx-editor-save-btn" :disabled="!canSave" @click="handleSave">
                <span v-if="saving" class="spinner" aria-hidden="true" /><span>{{ saving ? 'Testing & Reloading...' : 'Validate (nginx -t) & Apply' }}</span>
              </button>
            </footer>
          </template>
        </template>
      </section>
    </div>
  </Teleport>

  <HostCertbotModal
    :open="certbotOpen"
    :node-id="nodeId"
    :hostname="hostname"
    :initial-domain="certbotInitialDomain"
    @close="certbotOpen = false"
    @issued="handleCertbotIssued"
  />
</template>

<style scoped>
.ngx-dialog { width: min(940px, 96vw); max-height: 92vh; overflow-y: auto; display: flex; flex-direction: column; gap: 12px; }
.mode-switcher-bar { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.modal-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; }
.head-meta { display: flex; flex-direction: column; gap: 4px; min-width: 0; flex: 1; }
.sub-row, .editor-toolbar, .modal-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.editor-toolbar { justify-content: space-between; }
.modal-actions { justify-content: flex-end; padding-top: 8px; border-top: 1px solid var(--color-border-subtle); }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; word-break: break-all; }
.sub-row, .sub-copy { font-size: 11px; color: var(--text-muted); }
.text-danger, .field-err { font-size: 11px; color: var(--color-status-offline); }
.meta-form-row { display: grid; grid-template-columns: minmax(0, 1.3fr) minmax(0, 1fr) auto; gap: 10px; align-items: end; }
.toggle-col { justify-content: flex-end; }
.enable-toggle { display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-caption); color: var(--text-primary); cursor: pointer; min-height: 32px; }
.conflict-banner { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; padding: 10px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); font-size: var(--text-caption); }
.conflict-copy { display: flex; flex-direction: column; gap: 2px; flex: 1; min-width: 0; }
.test-fail-box { display: flex; flex-direction: column; gap: 8px; padding: 12px; border-radius: var(--rounded-md); background-color: var(--color-status-offline-bg); border: 1px solid var(--color-status-offline-border); color: var(--color-status-offline); font-size: var(--text-caption); }
.test-fail-head { display: flex; align-items: center; gap: 8px; }
.test-fail-stderr { margin: 0; padding: 10px 12px; border-radius: var(--rounded-sm); background-color: var(--bg-terminal); border: 1px solid var(--color-border-subtle); color: var(--text-primary); font-size: 11px; max-height: 180px; overflow: auto; white-space: pre-wrap; word-break: break-word; }
.editor-skeleton { display: flex; flex-direction: column; gap: 10px; }
.code-editor-shell { display: grid; grid-template-columns: 48px minmax(0, 1fr); border: 1px solid var(--color-border-strong); border-radius: var(--rounded-md); background-color: var(--bg-terminal); overflow: hidden; height: min(360px, 44vh); }
.line-gutter { margin: 0; padding: 10px 8px; border-right: 1px solid var(--color-border-subtle); background-color: var(--surface-1); color: var(--text-muted); font-size: 12px; line-height: 1.5; text-align: right; overflow: hidden; user-select: none; white-space: pre; }
.code-textarea { width: 100%; height: 100%; margin: 0; padding: 10px 12px; border: 0; background-color: transparent; color: var(--text-primary); font-size: 12px; line-height: 1.5; resize: none; overflow: auto; }
.code-textarea:focus { outline: none; }
.diff-view { border: 1px solid var(--color-border-strong); border-radius: var(--rounded-md); background-color: var(--bg-terminal); max-height: min(360px, 44vh); overflow: auto; font-size: 12px; line-height: 1.5; }
.diff-empty { padding: 16px; color: var(--text-muted); text-align: center; }
.diff-row { display: grid; grid-template-columns: 44px 44px minmax(0, 1fr); gap: 8px; padding: 1px 10px; white-space: pre; }
.diff-ln { color: var(--text-muted); text-align: right; user-select: none; }
.diff-code { overflow-x: visible; }
.diff-add { background-color: var(--bg-pill-emerald); color: var(--fg-pill-emerald); }
.diff-rem { background-color: var(--bg-pill-rose); color: var(--fg-pill-rose); }
@media (max-width: 767.98px) { .meta-form-row { grid-template-columns: minmax(0, 1fr); } }
</style>
