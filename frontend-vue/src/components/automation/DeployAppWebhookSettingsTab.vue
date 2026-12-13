<script setup lang="ts">
import { computed, onBeforeUnmount, onUnmounted, ref, watch } from 'vue';
import { APPROVAL_UUID_REGEX } from '@/api/approvals';
import {
  ACTION_DEPLOY_APP_MUTATE,
  buildDeployAppRotateWebhookApprovalPayload,
  buildDeployWebhookUrl,
  rotateDeployWebhookSecret,
  type DeployAppDto,
} from '@/api/deployApps';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import { isAbortError } from '@/utils/format';

const props = defineProps<{
  app: DeployAppDto;
  workspaceId: string;
  canRotateWebhook: boolean;
}>();

const emit = defineEmits<{
  updated: [app: DeployAppDto];
  notice: [msg: string];
  error: [msg: string];
}>();

const auth = useAuthStore();
const appStore = useAppStore();

const rotateApprovalId = ref('');
const rotatedSecretOnce = ref<string | null>(null);
const rotatingSecret = ref(false);

let mutateController: AbortController | null = null;
let awaitingStepUp = false;
let tabEpoch = 0;

const originUrl = computed(() =>
  typeof window !== 'undefined' && window.location?.origin ? window.location.origin : '',
);
const webhookFullUrl = computed(() =>
  buildDeployWebhookUrl(originUrl.value, props.app.workspace_id || props.workspaceId, props.app.id),
);
const rotateApprovalPayload = computed<Record<string, unknown>>(() =>
  buildDeployAppRotateWebhookApprovalPayload(props.app.id),
);

function resetState(): void {
  tabEpoch += 1;
  mutateController?.abort();
  mutateController = null;
  rotatingSecret.value = false;
  rotateApprovalId.value = '';
  rotatedSecretOnce.value = null;
  if (awaitingStepUp) {
    awaitingStepUp = false;
    appStore.cancelStepUp();
  }
}

watch(() => props.app.id, resetState);
onBeforeUnmount(resetState);
onUnmounted(resetState);

async function handleRotateWebhookSecret(): Promise<void> {
  if (rotatingSecret.value || !props.canRotateWebhook) return;
  if (!auth.canBypassFourEyes && !APPROVAL_UUID_REGEX.test(rotateApprovalId.value.trim())) {
    emit('error', 'Approved 4-Eyes ticket UUID is required to rotate webhook secret.');
    return;
  }
  const { id: appId, slug: appSlug } = props.app;
  const myEpoch = tabEpoch;
  rotatingSecret.value = true;
  mutateController?.abort();
  const ctrl = new AbortController();
  mutateController = ctrl;
  try {
    awaitingStepUp = true;
    let tok: string | null = null;
    try {
      tok = await appStore.requestStepUp({
        actionSummary: `Rotate Webhook Secret (${appSlug})`,
        resourceId: appId,
        action: ACTION_DEPLOY_APP_MUTATE,
        targetId: appId,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!tok || myEpoch !== tabEpoch) return;
    const res = await rotateDeployWebhookSecret(appId, tok, {
      approvalRequestId: rotateApprovalId.value.trim() || undefined,
      signal: ctrl.signal,
    });
    if (myEpoch !== tabEpoch) return;
    const oneTimeSecret = res.data.webhook_secret ?? null;
    const { webhook_secret: _drop, ...sanitized } = res.data;
    rotatedSecretOnce.value = oneTimeSecret;
    rotateApprovalId.value = '';
    emit('notice', 'Webhook secret rotated. Copy it now — it will not be shown again.');
    emit('updated', sanitized);
  } catch (err) {
    if (isAbortError(err) || myEpoch !== tabEpoch) return;
    emit('error', err instanceof Error ? err.message : 'Failed to rotate webhook secret.');
  } finally {
    if (myEpoch === tabEpoch) rotatingSecret.value = false;
  }
}
</script>

<template>
  <section class="section-stack" data-testid="deploy-webhook-settings-tab">
    <div class="card pad-card">
      <span class="field-label">Auto-Deploy Webhook Endpoint (GitHub HMAC-SHA256 / GitLab Token)</span>
      <div class="webhook-url-row">
        <code class="font-mono url-code">{{ webhookFullUrl }}</code>
        <CopyButton :value="webhookFullUrl" label="Copy URL" size="xs" />
      </div>
      <p class="sub-copy">
        Send <code>X-Hub-Signature-256: sha256=&lt;hmac&gt;</code> (GitHub) or <code>X-Gitlab-Token: &lt;secret&gt;</code> (GitLab).
        Auto-deploy is currently <strong>{{ app.auto_deploy ? 'Enabled' : 'Disabled' }}</strong>.
      </p>
      <div v-if="(app.watch_paths?.length ?? 0) > 0 || app.tag_pattern" class="meta-pills">
        <span v-if="app.tag_pattern" class="badge badge-sky font-mono">
          Tag: {{ app.tag_pattern }}
        </span>
        <span v-for="wp in app.watch_paths ?? []" :key="wp" class="badge badge-neutral font-mono">
          Path: {{ wp }}
        </span>
      </div>
    </div>

    <div v-if="rotatedSecretOnce" class="secret-reveal-banner" role="status" data-testid="drawer-rotated-secret-banner">
      <div class="toolbar-row">
        <strong>New One-Time Webhook Secret</strong>
        <div class="btn-row">
          <CopyButton :value="rotatedSecretOnce" label="Copy Secret" size="xs" />
          <button type="button" class="btn btn-ghost btn-xs" @click="rotatedSecretOnce = null">Dismiss</button>
        </div>
      </div>
      <code class="font-mono secret-code">{{ rotatedSecretOnce }}</code>
    </div>

    <div v-if="canRotateWebhook" class="card pad-card">
      <div class="toolbar-row">
        <div>
          <strong>Rotate Webhook Secret</strong>
          <p class="sub-copy">Immediately invalidates the prior HMAC secret and returns a new one-time secret.</p>
        </div>
        <button
          type="button"
          class="btn btn-secondary btn-xs"
          data-testid="rotate-webhook-secret-btn"
          :disabled="rotatingSecret"
          @click="handleRotateWebhookSecret"
        >
          <span v-if="rotatingSecret" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="key-round" :size="13" />
          <span>Rotate Webhook Secret</span>
        </button>
      </div>
      <FourEyesApprovalBar
        v-model="rotateApprovalId"
        :action-kind="ACTION_DEPLOY_APP_MUTATE"
        :target-id="app.id"
        :payload="rotateApprovalPayload"
        mandatory
        :disabled="rotatingSecret"
      />
    </div>
  </section>
</template>

<style scoped>
.section-stack { display: flex; flex-direction: column; gap: 12px; }
.toolbar-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.meta-pills, .btn-row { display: inline-flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.pad-card { padding: 14px; display: flex; flex-direction: column; gap: 10px; }
.sub-copy { font-size: 11px; color: var(--text-muted); margin: 0; }
.webhook-url-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 8px 10px; border-radius: var(--rounded-md); background-color: var(--bg-field); border: 1px solid var(--color-border-subtle); flex-wrap: wrap; }
.url-code, .secret-code { font-size: 12px; word-break: break-all; color: var(--text-primary); }
.secret-reveal-banner { padding: 12px 14px; border-radius: var(--rounded-md); background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); display: flex; flex-direction: column; gap: 8px; }
</style>
