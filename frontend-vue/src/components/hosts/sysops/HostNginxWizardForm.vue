<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import { APPROVAL_UUID_REGEX } from '@/api/approvals';
import { ApiError } from '@/api/client';
import { sha256HexBytes } from '@/api/hostFiles';
import {
  ACTION_HOST_NGINX_MUTATE,
  DEFAULT_NGINX_CLIENT_MAX_BODY_SIZE_MB,
  MAX_NGINX_CLIENT_MAX_BODY_SIZE_MB,
  MAX_NGINX_RATE_LIMIT_RPS,
  MAX_NGINX_SERVER_NAMES,
  MIN_NGINX_CLIENT_MAX_BODY_SIZE_MB,
  MIN_NGINX_RATE_LIMIT_RPS,
  NGINX_LAYOUT,
  applyHostNginxWizard,
  buildNginxWizardApplyApprovalPayload,
  extractNginxTestFailure,
  previewHostNginxWizard,
  validateNginxServerNameClient,
  validateNginxUpstreamUrlClient,
  validateNginxVhostForLayoutClient,
  type NginxConfigTestFailedDetails,
  type NginxReverseProxySpec,
  type NginxVhostApplyResponse,
  type NginxVhostLayout,
} from '@/api/sysops';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import { isAbortError } from '@/utils/format';

export interface CertOverridePayload {
  certPath: string;
  keyPath: string;
  domain?: string;
}

const props = defineProps<{
  nodeId: string;
  hostname: string;
  defaultLayout: NginxVhostLayout;
  certOverride?: CertOverridePayload | null;
}>();

const emit = defineEmits<{
  saved: [res: NginxVhostApplyResponse];
  'open-certbot': [domain: string];
  'switch-to-raw': [payload: { name: string; layout: NginxVhostLayout; content: string; enabled: boolean }];
  cancel: [];
}>();

const app = useAppStore();
const auth = useAuthStore();
const uid = useId();
const fnId = `ngx-wiz-fn-${uid}`;
const domainsId = `ngx-wiz-dom-${uid}`;
const upstreamId = `ngx-wiz-up-${uid}`;
const wsId = `ngx-wiz-ws-${uid}`;
const secId = `ngx-wiz-sec-${uid}`;
const tlsId = `ngx-wiz-tls-${uid}`;
const httpsRedirId = `ngx-wiz-redir-${uid}`;
const certPathId = `ngx-wiz-cert-${uid}`;
const keyPathId = `ngx-wiz-key-${uid}`;
const maxBodyId = `ngx-wiz-body-${uid}`;
const rpsId = `ngx-wiz-rps-${uid}`;

const vhostFilename = ref(props.defaultLayout === NGINX_LAYOUT.CONF_D ? 'app.conf' : 'app');
const domainsText = ref('');
const upstreamUrl = ref('');
const enableWebsocket = ref(false);
const extraSecurityHeaders = ref(true);
const enableTls = ref(false);
const forceHttpsRedirect = ref(false);
const sslCertPath = ref('');
const sslKeyPath = ref('');
const clientMaxBodySizeMb = ref<number | string>(DEFAULT_NGINX_CLIENT_MAX_BODY_SIZE_MB);
const rateLimitRps = ref<number | string>('');

const previewing = ref(false);
const applying = ref(false);
const previewContent = ref<string | null>(null);
const previewSha256 = ref<string | null>(null);
const previewSpecKey = ref<string>('');
const previewError = ref<string | null>(null);
const applyError = ref<string | null>(null);
const testFailed = ref<NginxConfigTestFailedDetails | null>(null);
const approvalRequestId = ref('');

let previewController: AbortController | null = null;
let applyController: AbortController | null = null;
let awaitingStepUp = false;

const parsedServerNames = computed(() =>
  domainsText.value
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean),
);

const primaryDomain = computed(() => {
  const first = parsedServerNames.value[0] ?? '';
  return first.startsWith('*.') ? first.slice(2) : first;
});

const filenameError = computed(() => validateNginxVhostForLayoutClient(vhostFilename.value, props.defaultLayout));

const domainsError = computed<string | null>(() => {
  const names = parsedServerNames.value;
  if (names.length === 0) return 'Enter at least one public domain (comma or space separated).';
  if (names.length > MAX_NGINX_SERVER_NAMES) {
    return `At most ${MAX_NGINX_SERVER_NAMES} server names are permitted.`;
  }
  for (const name of names) {
    const err = validateNginxServerNameClient(name);
    if (err) return err;
  }
  return null;
});

const upstreamError = computed(() => validateNginxUpstreamUrlClient(upstreamUrl.value));

const parsedMaxBodyMb = computed<number | null>(() => {
  const raw = String(clientMaxBodySizeMb.value).trim();
  if (!/^\d+$/.test(raw)) return null;
  const num = Number.parseInt(raw, 10);
  if (num < MIN_NGINX_CLIENT_MAX_BODY_SIZE_MB || num > MAX_NGINX_CLIENT_MAX_BODY_SIZE_MB) return null;
  return num;
});

const maxBodyError = computed<string | null>(() =>
  parsedMaxBodyMb.value === null
    ? `Must be ${MIN_NGINX_CLIENT_MAX_BODY_SIZE_MB}–${MAX_NGINX_CLIENT_MAX_BODY_SIZE_MB} MiB.`
    : null,
);

const parsedRateLimitRps = computed<number | null | undefined>(() => {
  const raw = String(rateLimitRps.value).trim();
  if (!raw) return undefined;
  if (!/^\d+$/.test(raw)) return null;
  const num = Number.parseInt(raw, 10);
  if (num < MIN_NGINX_RATE_LIMIT_RPS || num > MAX_NGINX_RATE_LIMIT_RPS) return null;
  return num;
});

const rateLimitError = computed<string | null>(() =>
  parsedRateLimitRps.value === null
    ? `Rate limit must be ${MIN_NGINX_RATE_LIMIT_RPS}–${MAX_NGINX_RATE_LIMIT_RPS} req/s.`
    : null,
);

const validationError = computed<string | null>(
  () =>
    filenameError.value ??
    domainsError.value ??
    upstreamError.value ??
    maxBodyError.value ??
    rateLimitError.value ??
    null,
);

function buildSpec(): NginxReverseProxySpec | null {
  if (validationError.value || parsedMaxBodyMb.value === null || parsedRateLimitRps.value === null) {
    return null;
  }
  return {
    vhost_filename: vhostFilename.value.trim(),
    server_names: parsedServerNames.value,
    upstream_url: upstreamUrl.value.trim(),
    enable_websocket: enableWebsocket.value,
    client_max_body_size_mb: parsedMaxBodyMb.value,
    force_https_redirect: enableTls.value && forceHttpsRedirect.value,
    enable_tls: enableTls.value,
    ssl_cert_path: enableTls.value && sslCertPath.value.trim() ? sslCertPath.value.trim() : null,
    ssl_key_path: enableTls.value && sslKeyPath.value.trim() ? sslKeyPath.value.trim() : null,
    extra_security_headers: extraSecurityHeaders.value,
    rate_limit_rps: parsedRateLimitRps.value ?? null,
  };
}

const currentSpec = computed<NginxReverseProxySpec | null>(() => buildSpec());
const currentSpecKey = computed(() => (currentSpec.value ? JSON.stringify(currentSpec.value) : ''));
const hasFreshPreview = computed(
  () => Boolean(previewSha256.value && previewSpecKey.value && previewSpecKey.value === currentSpecKey.value),
);

const approvalPayload = computed<Record<string, unknown> | null>(() => {
  const spec = currentSpec.value;
  if (!props.nodeId || !spec || !hasFreshPreview.value || !previewSha256.value) return null;
  return buildNginxWizardApplyApprovalPayload(props.nodeId, spec, previewSha256.value);
});

const canPreview = computed(() => Boolean(props.nodeId && !validationError.value && !previewing.value && !applying.value));

const canApply = computed(() => {
  if (!props.nodeId || Boolean(validationError.value) || applying.value) return false;
  if (auth.canBypassFourEyes) return true;
  return hasFreshPreview.value && APPROVAL_UUID_REGEX.test(approvalRequestId.value.trim());
});

function cancelStepUpIfWaiting(): void {
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
}

function abortAll(): void {
  previewController?.abort();
  previewController = null;
  applyController?.abort();
  applyController = null;
  previewing.value = false;
  applying.value = false;
  cancelStepUpIfWaiting();
}

async function handlePreview(): Promise<void> {
  const spec = buildSpec();
  if (!spec || !props.nodeId || previewing.value) return;
  const specKey = JSON.stringify(spec);
  previewController?.abort();
  const ctrl = new AbortController();
  previewController = ctrl;
  previewing.value = true;
  previewError.value = null;
  try {
    const res = await previewHostNginxWizard(props.nodeId, spec, ctrl.signal);
    if (previewController !== ctrl || ctrl.signal.aborted) return;
    const rendered = res.data.content ?? res.data.rendered_config ?? '';
    const digest = res.data.sha256?.trim() || (rendered ? await sha256HexBytes(rendered) : '');
    if (previewController !== ctrl || ctrl.signal.aborted) return;
    previewContent.value = rendered;
    previewSha256.value = digest || null;
    previewSpecKey.value = specKey;
  } catch (err) {
    if (isAbortError(err) || previewController !== ctrl) return;
    previewError.value = err instanceof Error ? err.message : 'Failed to render Nginx preview.';
  } finally {
    if (previewController === ctrl) {
      previewController = null;
      previewing.value = false;
    }
  }
}

async function handleApply(): Promise<void> {
  const spec = buildSpec();
  if (!spec || !props.nodeId || !canApply.value) return;
  applyController?.abort();
  const ctrl = new AbortController();
  applyController = ctrl;
  applying.value = true;
  applyError.value = null;
  testFailed.value = null;

  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await app.requestStepUp({
        actionSummary: `Apply Nginx Proxy Wizard ${spec.vhost_filename} on ${props.hostname}`,
        resourceId: props.nodeId,
        action: ACTION_HOST_NGINX_MUTATE,
        targetId: props.nodeId,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken || ctrl.signal.aborted) return;

    const res = await applyHostNginxWizard(props.nodeId, spec, {
      stepUpToken,
      approvalRequestId: approvalRequestId.value.trim() || undefined,
      signal: ctrl.signal,
    });
    if (applyController !== ctrl || ctrl.signal.aborted) return;
    approvalRequestId.value = '';
    emit('saved', res.data);
  } catch (err) {
    if (isAbortError(err) || applyController !== ctrl) return;
    const ngxErr = extractNginxTestFailure(err);
    if (ngxErr) {
      testFailed.value = ngxErr;
    } else if (err instanceof ApiError && (err.status === 409 || err.code === 'CONFLICT')) {
      applyError.value = err.message || 'Vhost changed concurrently on host. Reload or inspect before applying.';
    } else {
      applyError.value = err instanceof Error ? err.message : 'Failed to apply Nginx proxy wizard vhost.';
    }
  } finally {
    if (applyController === ctrl) {
      applyController = null;
      applying.value = false;
    }
  }
}

function handleSwitchToRaw(): void {
  if (!previewContent.value) return;
  emit('switch-to-raw', {
    name: vhostFilename.value.trim(),
    layout: props.defaultLayout,
    content: previewContent.value,
    enabled: true,
  });
}

watch(
  () => props.defaultLayout,
  (nextLayout) => {
    if (!vhostFilename.value.trim()) {
      vhostFilename.value = nextLayout === NGINX_LAYOUT.CONF_D ? 'app.conf' : 'app';
    }
  },
);

watch(
  () => props.certOverride,
  (override) => {
    if (!override) return;
    enableTls.value = true;
    sslCertPath.value = override.certPath;
    sslKeyPath.value = override.keyPath;
    if (!domainsText.value.trim() && override.domain) {
      domainsText.value = override.domain;
    }
  },
  { deep: true },
);

watch(enableTls, (on) => {
  if (!on) forceHttpsRedirect.value = false;
});

watch(
  () => auth.workspaceId,
  () => {
    abortAll();
  },
);

onUnmounted(() => {
  abortAll();
});

defineExpose({ applying });
</script>

<template>
  <div class="wizard-shell" data-testid="nginx-wizard-form">
    <div v-if="testFailed" class="test-fail-box" role="alert" data-testid="nginx-wizard-test-failed-banner">
      <div class="test-fail-head">
        <BaseIcon name="lucide:shield-alert" :size="16" />
        <strong>
          {{
            testFailed.rolled_back
              ? `422 nginx -t Failed (exit ${testFailed.exit_code}) — Auto-Rolled Back Safely`
              : `CRITICAL: nginx -t Failed (exit ${testFailed.exit_code}) & Automatic Rollback Failed`
          }}
        </strong>
      </div>
      <pre class="test-fail-stderr font-mono">{{ testFailed.nginx_test_stderr }}</pre>
      <p v-if="testFailed.restore_error" class="sub-copy font-mono">Restore Error: {{ testFailed.restore_error }}</p>
    </div>

    <div v-if="applyError" class="alert-banner" role="alert" data-testid="nginx-wizard-error">
      <BaseIcon name="alert-circle" :size="15" />
      <span>{{ applyError }}</span>
    </div>

    <div class="field-group">
      <label :for="fnId" class="field-label">Vhost Filename</label>
      <input
        :id="fnId"
        v-model="vhostFilename"
        type="text"
        class="input input-sm font-mono"
        data-testid="nginx-wizard-filename-input"
        placeholder="app.conf"
        :disabled="applying"
      />
      <span v-if="vhostFilename.trim() && filenameError" class="field-err">{{ filenameError }}</span>
      <span v-else class="sub-copy">
        Applied enabled using host Nginx layout ({{ defaultLayout }}) with atomic <code>nginx -t</code> validation.
      </span>
    </div>

    <div class="wiz-grid-2">
      <div class="field-group">
        <label :for="domainsId" class="field-label">Server Names (FQDNs)</label>
        <input
          :id="domainsId"
          v-model="domainsText"
          type="text"
          class="input input-sm font-mono"
          data-testid="nginx-wizard-domains-input"
          placeholder="app.example.com, www.example.com"
          :disabled="applying"
        />
        <span v-if="domainsText.trim() && domainsError" class="field-err">{{ domainsError }}</span>
        <span v-else class="sub-copy">Comma or space separated domains (max {{ MAX_NGINX_SERVER_NAMES }}).</span>
      </div>

      <div class="field-group">
        <label :for="upstreamId" class="field-label">Upstream Proxy Target</label>
        <input
          :id="upstreamId"
          v-model="upstreamUrl"
          type="text"
          class="input input-sm font-mono"
          data-testid="nginx-wizard-upstream-input"
          placeholder="http(s) upstream target (e.g. app-service:3000)"
          :disabled="applying"
        />
        <span v-if="upstreamUrl.trim() && upstreamError" class="field-err">{{ upstreamError }}</span>
        <span v-else class="sub-copy">HTTP or HTTPS upstream URL passed to proxy_pass.</span>
      </div>
    </div>

    <div class="wiz-grid-2">
      <div class="field-group">
        <label :for="maxBodyId" class="field-label">Max Upload Body Size (MiB)</label>
        <input
          :id="maxBodyId"
          v-model="clientMaxBodySizeMb"
          type="number"
          :min="MIN_NGINX_CLIENT_MAX_BODY_SIZE_MB"
          :max="MAX_NGINX_CLIENT_MAX_BODY_SIZE_MB"
          class="input input-sm font-mono"
          data-testid="nginx-wizard-max-body-input"
          :disabled="applying"
        />
        <span v-if="maxBodyError" class="field-err">{{ maxBodyError }}</span>
      </div>

      <div class="field-group">
        <label :for="rpsId" class="field-label">Rate Limit (req/s, optional)</label>
        <input
          :id="rpsId"
          v-model="rateLimitRps"
          type="number"
          :min="MIN_NGINX_RATE_LIMIT_RPS"
          :max="MAX_NGINX_RATE_LIMIT_RPS"
          class="input input-sm font-mono"
          data-testid="nginx-wizard-rate-limit-input"
          placeholder="Unlimited"
          :disabled="applying"
        />
        <span v-if="rateLimitError" class="field-err">{{ rateLimitError }}</span>
      </div>
    </div>

    <div class="toggle-grid">
      <label :for="wsId" class="toggle-tile">
        <input
          :id="wsId"
          v-model="enableWebsocket"
          type="checkbox"
          class="ui-switch"
          data-testid="nginx-wizard-websocket-toggle"
          :disabled="applying"
        />
        <span class="tile-copy">
          <strong>WebSocket Upgrade</strong>
          <span class="sub-copy">Adds HTTP/1.1 Upgrade &amp; Connection headers.</span>
        </span>
      </label>

      <label :for="secId" class="toggle-tile">
        <input
          :id="secId"
          v-model="extraSecurityHeaders"
          type="checkbox"
          class="ui-switch"
          data-testid="nginx-wizard-security-headers-toggle"
          :disabled="applying"
        />
        <span class="tile-copy">
          <strong>Hardened Security Headers</strong>
          <span class="sub-copy">HSTS, X-Content-Type-Options, Referrer-Policy.</span>
        </span>
      </label>

      <label :for="tlsId" class="toggle-tile">
        <input
          :id="tlsId"
          v-model="enableTls"
          type="checkbox"
          class="ui-switch"
          data-testid="nginx-wizard-tls-toggle"
          :disabled="applying"
        />
        <span class="tile-copy">
          <strong>Enable HTTPS (TLS 1.2 / 1.3)</strong>
          <span class="sub-copy">Listen on 443 ssl http2 with Let's Encrypt or custom PEM.</span>
        </span>
      </label>

      <label :for="httpsRedirId" class="toggle-tile" :class="{ 'is-dimmed': !enableTls }">
        <input
          :id="httpsRedirId"
          v-model="forceHttpsRedirect"
          type="checkbox"
          class="ui-switch"
          data-testid="nginx-wizard-https-redirect-toggle"
          :disabled="applying || !enableTls"
        />
        <span class="tile-copy">
          <strong>Force HTTP -> HTTPS (301)</strong>
          <span class="sub-copy">Redirects port 80 requests to HTTPS automatically.</span>
        </span>
      </label>
    </div>

    <section v-if="enableTls" class="tls-panel">
      <div class="tls-head">
        <div class="tls-title">
          <BaseIcon name="lucide:lock" :size="14" />
          <span class="font-mono">TLS Certificate &amp; Private Key Paths</span>
        </div>
        <button
          type="button"
          class="btn btn-secondary btn-xs"
          data-testid="nginx-wizard-open-certbot-btn"
          :disabled="applying"
          @click="emit('open-certbot', primaryDomain)"
        >
          <BaseIcon name="lucide:shield-check" :size="13" />
          <span>Issue via Certbot</span>
        </button>
      </div>
      <div class="wiz-grid-2">
        <div class="field-group">
          <label :for="certPathId" class="field-label">Certificate Chain Path (optional)</label>
          <input
            :id="certPathId"
            v-model="sslCertPath"
            type="text"
            class="input input-sm font-mono"
            data-testid="nginx-wizard-cert-path-input"
            placeholder="/etc/letsencrypt/live/app.example.com/fullchain.pem"
            :disabled="applying"
          />
        </div>
        <div class="field-group">
          <label :for="keyPathId" class="field-label">Private Key Path (optional)</label>
          <input
            :id="keyPathId"
            v-model="sslKeyPath"
            type="text"
            class="input input-sm font-mono"
            data-testid="nginx-wizard-key-path-input"
            placeholder="/etc/letsencrypt/live/app.example.com/privkey.pem"
            :disabled="applying"
          />
        </div>
      </div>
    </section>

    <div class="preview-bar">
      <button
        type="button"
        class="btn btn-secondary btn-sm"
        data-testid="nginx-wizard-preview-btn"
        :disabled="!canPreview"
        @click="handlePreview"
      >
        <span v-if="previewing" class="spinner" aria-hidden="true" />
        <BaseIcon v-else name="lucide:eye" :size="14" />
        <span>{{ previewing ? 'Rendering Preview...' : 'Preview Rendered Config' }}</span>
      </button>
      <button
        v-if="previewContent"
        type="button"
        class="btn btn-ghost btn-xs"
        data-testid="nginx-wizard-edit-raw-btn"
        :disabled="applying"
        @click="handleSwitchToRaw"
      >
        Open in Raw Editor
      </button>
    </div>

    <div v-if="previewError" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="15" />
      <span>{{ previewError }}</span>
    </div>

    <div v-if="previewContent !== null" class="preview-box">
      <div class="preview-box-head">
        <span class="sub-copy font-mono">Rendered Nginx Vhost · {{ vhostFilename }}</span>
        <CopyButton :value="previewContent" size="xs" aria-label="Copy rendered Nginx config" />
      </div>
      <pre class="preview-code font-mono" data-testid="nginx-wizard-preview-output">{{ previewContent }}</pre>
    </div>

    <p
      v-if="!auth.canBypassFourEyes && !hasFreshPreview"
      class="sub-copy font-mono"
      data-testid="nginx-wizard-preview-required-hint"
    >
      Team 4-Eyes requires clicking "Preview Rendered Config" after editing so the peer approval digest binds the exact rendered vhost.
    </p>

    <FourEyesApprovalBar
      v-model="approvalRequestId"
      :action-kind="ACTION_HOST_NGINX_MUTATE"
      :target-id="nodeId"
      :target-label="`${hostname}:${vhostFilename || 'vhost'}`"
      :payload="approvalPayload"
      :mandatory="true"
      :reason="`Apply Nginx proxy wizard vhost ${vhostFilename} on ${hostname}`"
      input-test-id="nginx-wizard-approval-input"
      queue-btn-test-id="nginx-wizard-queue-approval-btn"
      :disabled="applying"
    />

    <footer class="modal-actions">
      <button type="button" class="btn btn-secondary" :disabled="applying" @click="emit('cancel')">
        Cancel
      </button>
      <button
        type="button"
        class="btn btn-primary"
        data-testid="nginx-wizard-apply-btn"
        :disabled="!canApply"
        @click="handleApply"
      >
        <span v-if="applying" class="spinner" aria-hidden="true" />
        <span>{{ applying ? 'Validating & Applying...' : 'Apply Wizard Vhost (nginx -t)' }}</span>
      </button>
    </footer>
  </div>
</template>

<style scoped>
.wizard-shell {
  display: flex;
  flex-direction: column;
  gap: 12px;
  min-width: 0;
}

.wiz-grid-2 {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
}

.toggle-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px;
}

.toggle-col {
  justify-content: flex-end;
}

.inline-switch {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: var(--text-caption);
  color: var(--text-primary);
  cursor: pointer;
  min-height: 32px;
}

.toggle-tile {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  padding: 10px 12px;
  border-radius: var(--rounded-md);
  border: 1px solid var(--color-border-subtle);
  background-color: var(--surface-1);
  cursor: pointer;
}

.toggle-tile.is-dimmed {
  opacity: 0.6;
  cursor: not-allowed;
}

.tile-copy {
  display: flex;
  flex-direction: column;
  gap: 2px;
  font-size: var(--text-caption);
  color: var(--text-primary);
}

.tls-panel {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 12px;
  border-radius: var(--rounded-md);
  border: 1px solid var(--color-border-subtle);
  background-color: var(--surface-1);
}

.tls-head,
.preview-bar,
.preview-box-head,
.modal-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.tls-head,
.preview-box-head {
  justify-content: space-between;
}

.tls-title {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: var(--text-caption);
  font-weight: 600;
  color: var(--text-primary);
}

.preview-box {
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 0;
  padding: 10px 12px;
  border-radius: var(--rounded-md);
  border: 1px solid var(--color-border-strong);
  background-color: var(--bg-terminal);
}

.preview-code {
  margin: 0;
  font-size: 12px;
  line-height: 1.5;
  color: var(--text-primary);
  max-height: 220px;
  overflow: auto;
  white-space: pre;
}

.test-fail-box {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 12px;
  border-radius: var(--rounded-md);
  background-color: var(--color-status-offline-bg);
  border: 1px solid var(--color-status-offline-border);
  color: var(--color-status-offline);
  font-size: var(--text-caption);
}

.test-fail-head {
  display: flex;
  align-items: center;
  gap: 8px;
}

.test-fail-stderr {
  margin: 0;
  padding: 10px 12px;
  border-radius: var(--rounded-sm);
  background-color: var(--bg-terminal);
  border: 1px solid var(--color-border-subtle);
  color: var(--text-primary);
  font-size: 11px;
  max-height: 180px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-word;
}

.sub-copy {
  font-size: 11px;
  color: var(--text-muted);
}

.field-err {
  font-size: 11px;
  color: var(--color-status-offline);
}

.modal-actions {
  justify-content: flex-end;
  padding-top: 8px;
  border-top: 1px solid var(--color-border-subtle);
}

@media (max-width: 767.98px) {
  .wiz-grid-2,
  .toggle-grid {
    grid-template-columns: minmax(0, 1fr);
  }

  .modal-actions .btn,
  .preview-bar .btn {
    min-height: 44px;
  }
}
</style>
