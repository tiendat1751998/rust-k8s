<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import { validatePagerDutyRoutingKey } from '@/api/alerts';
import {
  CHANNEL_KIND,
  SMTP_TLS_MODE,
  parseEmailRecipientList,
  testNotificationChannel,
  updateWorkspaceSettings,
  validateDiscordWebhookUrl,
  validateSlackWebhookUrl,
  validateSmtpConfig,
  type ChannelKind,
  type ChannelTestOutcome,
  type SmtpTlsMode,
  type UpdateWorkspaceSettingsRequest,
  type WorkspaceSettingsDto,
} from '@/api/settings';
import BaseIcon from '@/components/common/BaseIcon.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import { useAuthStore } from '@/stores/authStore';

const DEFAULT_STARTTLS_PORT = 587;
const DEFAULT_SMTPS_PORT = 465;

const props = withDefaults(
  defineProps<{
    settings: WorkspaceSettingsDto;
    embedded?: boolean;
  }>(),
  {
    embedded: false,
  },
);

const emit = defineEmits<{
  updated: [settings: WorkspaceSettingsDto];
}>();

const auth = useAuthStore();

const uid = useId();
const slackUrlId = `ext-slack-${uid}`;
const discordUrlId = `ext-discord-${uid}`;
const pagerdutyKeyId = `ext-pagerduty-${uid}`;
const smtpHostId = `ext-smtp-host-${uid}`;
const smtpPortId = `ext-smtp-port-${uid}`;
const smtpTlsId = `ext-smtp-tls-${uid}`;
const smtpUserId = `ext-smtp-user-${uid}`;
const smtpPassId = `ext-smtp-pass-${uid}`;
const smtpFromId = `ext-smtp-from-${uid}`;
const smtpToId = `ext-smtp-to-${uid}`;

// Write-only secret drafts (cleared after save — raw secrets are never echoed back)
const slackUrlDraft = ref('');
const clearSlack = ref(false);
const discordUrlDraft = ref('');
const clearDiscord = ref(false);
const pagerdutyKeyDraft = ref('');
const clearPagerDuty = ref(false);

const smtpHost = ref('');
const smtpPortRaw = ref(String(DEFAULT_STARTTLS_PORT));
const smtpTlsMode = ref<SmtpTlsMode>(SMTP_TLS_MODE.STARTTLS);
const smtpUsername = ref('');
const smtpPasswordDraft = ref('');
const smtpFrom = ref('');
const smtpToRaw = ref('');

const saving = ref(false);
const testing = ref<ChannelKind | null>(null);
const lastTest = ref<ChannelTestOutcome | null>(null);
const errorMessage = ref<string | null>(null);
const noticeMessage = ref<string | null>(null);

const slackConfigured = computed(() => Boolean(props.settings.slack_webhook_url_masked));
const discordConfigured = computed(() => Boolean(props.settings.discord_webhook_url_masked));
const pagerdutyConfigured = computed(() => Boolean(props.settings.pagerduty_routing_key_masked));
const smtpConfigured = computed(() => Boolean(props.settings.smtp_host && props.settings.smtp_from_email));
const smtpPasswordConfigured = computed(() => Boolean(props.settings.smtp_password_masked));

const validationError = computed(() => {
  if (!clearSlack.value && slackUrlDraft.value.trim()) {
    const err = validateSlackWebhookUrl(slackUrlDraft.value);
    if (err) return err;
  }
  if (!clearDiscord.value && discordUrlDraft.value.trim()) {
    const err = validateDiscordWebhookUrl(discordUrlDraft.value);
    if (err) return err;
  }
  if (!clearPagerDuty.value && pagerdutyKeyDraft.value.trim()) {
    const err = validatePagerDutyRoutingKey(pagerdutyKeyDraft.value);
    if (err) return err;
  }
  const hasAnySmtp =
    Boolean(smtpHost.value.trim()) ||
    Boolean(smtpFrom.value.trim()) ||
    Boolean(smtpToRaw.value.trim()) ||
    Boolean(smtpPasswordDraft.value.trim());
  if (hasAnySmtp) {
    const portNum = Number(String(smtpPortRaw.value ?? '').trim());
    const err = validateSmtpConfig({
      host: smtpHost.value,
      port: portNum,
      tls_mode: smtpTlsMode.value,
      from: smtpFrom.value,
      to: parseEmailRecipientList(smtpToRaw.value),
    });
    if (err) return err;
  }
  return null;
});

watch(
  () => props.settings,
  (s) => {
    smtpHost.value = s.smtp_host ?? '';
    smtpPortRaw.value = String(
      s.smtp_port ?? (s.smtp_tls_mode === SMTP_TLS_MODE.SMTPS ? DEFAULT_SMTPS_PORT : DEFAULT_STARTTLS_PORT),
    );
    smtpTlsMode.value = s.smtp_tls_mode ?? SMTP_TLS_MODE.STARTTLS;
    smtpUsername.value = s.smtp_username ?? '';
    smtpFrom.value = s.smtp_from_email ?? '';
    smtpToRaw.value = Array.isArray(s.smtp_to_emails) ? s.smtp_to_emails.join(', ') : '';
    slackUrlDraft.value = '';
    discordUrlDraft.value = '';
    pagerdutyKeyDraft.value = '';
    smtpPasswordDraft.value = '';
    clearSlack.value = false;
    clearDiscord.value = false;
    clearPagerDuty.value = false;
  },
  { immediate: true },
);

function wipeSecretDrafts(): void {
  slackUrlDraft.value = '';
  discordUrlDraft.value = '';
  pagerdutyKeyDraft.value = '';
  smtpPasswordDraft.value = '';
  clearSlack.value = false;
  clearDiscord.value = false;
  clearPagerDuty.value = false;
}

watch(
  () => auth.workspaceId,
  () => {
    wipeSecretDrafts();
    errorMessage.value = null;
    noticeMessage.value = null;
    lastTest.value = null;
  },
);

onUnmounted(() => {
  wipeSecretDrafts();
});

function handleTlsModeChange(): void {
  const curPort = Number(String(smtpPortRaw.value ?? '').trim());
  if (smtpTlsMode.value === SMTP_TLS_MODE.SMTPS && curPort === DEFAULT_STARTTLS_PORT) {
    smtpPortRaw.value = String(DEFAULT_SMTPS_PORT);
  } else if (smtpTlsMode.value === SMTP_TLS_MODE.STARTTLS && curPort === DEFAULT_SMTPS_PORT) {
    smtpPortRaw.value = String(DEFAULT_STARTTLS_PORT);
  }
}

function buildUpdatePayload(): UpdateWorkspaceSettingsRequest {
  const payload: UpdateWorkspaceSettingsRequest = {};
  if (clearSlack.value) {
    payload.slack_webhook_url = null;
  } else if (slackUrlDraft.value.trim()) {
    payload.slack_webhook_url = slackUrlDraft.value.trim();
  }

  if (clearDiscord.value) {
    payload.discord_webhook_url = null;
  } else if (discordUrlDraft.value.trim()) {
    payload.discord_webhook_url = discordUrlDraft.value.trim();
  }

  if (clearPagerDuty.value) {
    payload.pagerduty_routing_key = null;
  } else if (pagerdutyKeyDraft.value.trim()) {
    payload.pagerduty_routing_key = pagerdutyKeyDraft.value.trim();
  }

  const cleanHost = smtpHost.value.trim();
  if (cleanHost) {
    payload.smtp_host = cleanHost;
    payload.smtp_port = Number(String(smtpPortRaw.value ?? '').trim());
    payload.smtp_tls_mode = smtpTlsMode.value;
    payload.smtp_username = smtpUsername.value.trim() || null;
    if (smtpPasswordDraft.value.trim()) {
      payload.smtp_password = smtpPasswordDraft.value.trim();
    }
    payload.smtp_from_email = smtpFrom.value.trim();
    payload.smtp_to_emails = parseEmailRecipientList(smtpToRaw.value);
  } else if (smtpConfigured.value) {
    payload.smtp_host = null;
    payload.smtp_port = null;
    payload.smtp_tls_mode = null;
    payload.smtp_username = null;
    payload.smtp_password = null;
    payload.smtp_from_email = null;
    payload.smtp_to_emails = null;
  }
  return payload;
}

async function handleSaveExtended(): Promise<void> {
  if (saving.value || validationError.value) return;
  saving.value = true;
  errorMessage.value = null;
  noticeMessage.value = null;

  const payload = buildUpdatePayload();

  try {
    const res = await updateWorkspaceSettings(payload);
    // Wipe raw secret inputs immediately after save so secrets are never echoed in DOM
    wipeSecretDrafts();
    emit('updated', res.data);
    noticeMessage.value = 'Slack, Discord, PagerDuty & SMTP channel settings saved (credentials encrypted at rest).';
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to save extended notification channels.';
  } finally {
    saving.value = false;
  }
}

defineExpose({
  buildUpdatePayload,
  wipeSecretDrafts,
  validationError,
});

async function runExtendedTest(channel: ChannelKind): Promise<void> {
  if (testing.value) return;
  testing.value = channel;
  errorMessage.value = null;
  lastTest.value = null;
  try {
    const payload =
      channel === CHANNEL_KIND.SLACK
        ? {
            channel: CHANNEL_KIND.SLACK,
            ...(slackUrlDraft.value.trim() ? { slack_webhook_url: slackUrlDraft.value.trim() } : {}),
          }
        : channel === CHANNEL_KIND.DISCORD
          ? {
              channel: CHANNEL_KIND.DISCORD,
              ...(discordUrlDraft.value.trim() ? { discord_webhook_url: discordUrlDraft.value.trim() } : {}),
            }
          : channel === CHANNEL_KIND.PAGERDUTY
            ? {
                channel: CHANNEL_KIND.PAGERDUTY,
                ...(pagerdutyKeyDraft.value.trim()
                  ? { pagerduty_routing_key: pagerdutyKeyDraft.value.trim() }
                  : {}),
              }
            : {
              channel: CHANNEL_KIND.EMAIL,
              ...(smtpHost.value.trim()
                ? {
                    smtp_host: smtpHost.value.trim(),
                    smtp_port: Number(String(smtpPortRaw.value ?? '').trim()),
                    smtp_tls_mode: smtpTlsMode.value,
                    ...(smtpUsername.value.trim() ? { smtp_username: smtpUsername.value.trim() } : {}),
                    ...(smtpPasswordDraft.value.trim() ? { smtp_password: smtpPasswordDraft.value.trim() } : {}),
                    smtp_from_email: smtpFrom.value.trim(),
                    smtp_to_emails: parseEmailRecipientList(smtpToRaw.value),
                  }
                : {}),
            };
    const res = await testNotificationChannel(payload);
    lastTest.value = res.data;
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : `${channel} test delivery failed.`;
  } finally {
    testing.value = null;
  }
}
</script>

<template>
  <div class="ext-stack" data-testid="extended-channels-panel">
    <div v-if="noticeMessage" class="notice-banner" role="status">{{ noticeMessage }}</div>
    <div v-if="errorMessage" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" /><span>{{ errorMessage }}</span>
    </div>
    <div v-if="lastTest" class="card test-banner" role="status">
      <StatusDot :status="lastTest.ok ? 'online' : 'failed'" :label="lastTest.ok ? 'Delivery OK' : 'Delivery Failed'" />
      <span class="font-mono">{{ lastTest.channel }} · {{ lastTest.latency_ms }} ms</span>
    </div>

    <div class="ext-grid">
      <!-- Slack Webhook -->
      <section class="card ext-ch-card">
        <header class="ext-ch-head">
          <div class="ext-head-left">
            <span class="ext-ch-icon" aria-hidden="true"><BaseIcon name="bell" :size="15" /></span>
            <div class="ext-title-row">
              <h3 class="ext-title">Slack Incoming Webhook</h3>
              <span class="badge font-mono" :class="slackConfigured ? 'badge-emerald' : 'badge-neutral'">
                {{ slackConfigured ? 'Configured' : 'Not Set' }}
              </span>
            </div>
          </div>
          <button
            type="button"
            class="btn btn-secondary btn-sm"
            data-testid="ext-test-slack-btn"
            :disabled="testing !== null || (!slackConfigured && !slackUrlDraft.trim())"
            @click="runExtendedTest(CHANNEL_KIND.SLACK)"
          >
            {{ testing === CHANNEL_KIND.SLACK ? 'Testing...' : 'Test Delivery' }}
          </button>
        </header>

        <div class="field-group">
          <label :for="slackUrlId" class="field-label">
            Slack Webhook HTTPS URL (Write-Only)
          </label>
          <input
            :id="slackUrlId"
            v-model="slackUrlDraft"
            type="password"
            class="input font-mono"
            autocomplete="off"
            :placeholder="slackConfigured ? 'Configured (enter new HTTPS URL to rotate)' : 'https://hooks.slack.com/services/...'"
            data-testid="ext-slack-url-input"
            :disabled="clearSlack"
          />
        </div>
        <label v-if="slackConfigured" class="clear-check">
          <input v-model="clearSlack" type="checkbox" class="ui-switch" />
          <span>Remove saved Slack webhook on save</span>
        </label>
      </section>

      <!-- Discord Webhook -->
      <section class="card ext-ch-card">
        <header class="ext-ch-head">
          <div class="ext-head-left">
            <span class="ext-ch-icon" aria-hidden="true"><BaseIcon name="bell" :size="15" /></span>
            <div class="ext-title-row">
              <h3 class="ext-title">Discord Webhook</h3>
              <span class="badge font-mono" :class="discordConfigured ? 'badge-emerald' : 'badge-neutral'">
                {{ discordConfigured ? 'Configured' : 'Not Set' }}
              </span>
            </div>
          </div>
          <button
            type="button"
            class="btn btn-secondary btn-sm"
            data-testid="ext-test-discord-btn"
            :disabled="testing !== null || (!discordConfigured && !discordUrlDraft.trim())"
            @click="runExtendedTest(CHANNEL_KIND.DISCORD)"
          >
            {{ testing === CHANNEL_KIND.DISCORD ? 'Testing...' : 'Test Delivery' }}
          </button>
        </header>

        <div class="field-group">
          <label :for="discordUrlId" class="field-label">
            Discord Webhook HTTPS URL (Write-Only)
          </label>
          <input
            :id="discordUrlId"
            v-model="discordUrlDraft"
            type="password"
            class="input font-mono"
            autocomplete="off"
            :placeholder="discordConfigured ? 'Configured (enter new HTTPS URL to rotate)' : 'https://discord.com/api/webhooks/...'"
            data-testid="ext-discord-url-input"
            :disabled="clearDiscord"
          />
        </div>
        <label v-if="discordConfigured" class="clear-check">
          <input v-model="clearDiscord" type="checkbox" class="ui-switch" />
          <span>Remove saved Discord webhook on save</span>
        </label>
      </section>
    </div>

    <!-- PagerDuty Events API v2 -->
    <section class="card ext-ch-card" data-testid="ext-pagerduty-card">
      <header class="ext-ch-head">
        <div class="ext-head-left">
          <span class="ext-ch-icon" aria-hidden="true"><BaseIcon name="bell" :size="15" /></span>
          <div class="ext-title-row">
            <h3 class="ext-title">PagerDuty Events API v2</h3>
            <span class="badge font-mono" :class="pagerdutyConfigured ? 'badge-emerald' : 'badge-neutral'">
              {{ pagerdutyConfigured ? 'Configured' : 'Not Set' }}
            </span>
          </div>
        </div>
        <button
          type="button"
          class="btn btn-secondary btn-sm"
          data-testid="ext-test-pagerduty-btn"
          :disabled="testing !== null || (!pagerdutyConfigured && !pagerdutyKeyDraft.trim())"
          @click="runExtendedTest(CHANNEL_KIND.PAGERDUTY)"
        >
          {{ testing === CHANNEL_KIND.PAGERDUTY ? 'Testing...' : 'Test Delivery' }}
        </button>
      </header>

      <div class="field-group">
        <label :for="pagerdutyKeyId" class="field-label">
          PagerDuty Integration / Routing Key (Write-Only)
        </label>
        <input
          :id="pagerdutyKeyId"
          v-model="pagerdutyKeyDraft"
          type="password"
          class="input font-mono"
          autocomplete="off"
          :placeholder="pagerdutyConfigured ? `${settings.pagerduty_routing_key_masked} (enter new key to rotate)` : '32-char PagerDuty Events v2 routing key'"
          data-testid="ext-pagerduty-key-input"
          :disabled="clearPagerDuty"
        />
      </div>
      <label v-if="pagerdutyConfigured" class="clear-check">
        <input v-model="clearPagerDuty" type="checkbox" class="ui-switch" data-testid="ext-pagerduty-clear-checkbox" />
        <span>Remove saved PagerDuty routing key on save</span>
      </label>
    </section>

    <!-- Email / SMTP (STARTTLS / SMTPS) -->
    <section class="card ext-ch-card">
      <header class="ext-ch-head">
        <div class="ext-head-left">
          <span class="ext-ch-icon" aria-hidden="true"><BaseIcon name="mail" :size="15" /></span>
          <div class="ext-title-row">
            <h3 class="ext-title">Email (SMTP STARTTLS / SMTPS)</h3>
            <span class="badge font-mono" :class="smtpConfigured ? 'badge-emerald' : 'badge-neutral'">
              {{ smtpConfigured ? 'Configured' : 'Not Set' }}
            </span>
          </div>
        </div>
        <button
          type="button"
          class="btn btn-secondary btn-sm"
          data-testid="ext-test-email-btn"
          :disabled="testing !== null || (!smtpConfigured && !smtpHost.trim())"
          @click="runExtendedTest(CHANNEL_KIND.EMAIL)"
        >
          {{ testing === CHANNEL_KIND.EMAIL ? 'Testing...' : 'Test Delivery' }}
        </button>
      </header>

      <div class="smtp-grid-3">
        <div class="field-group">
          <label :for="smtpHostId" class="field-label">SMTP Host</label>
          <input
            :id="smtpHostId"
            v-model="smtpHost"
            type="text"
            class="input font-mono"
            placeholder="smtp.example.com"
            data-testid="ext-smtp-host-input"
          />
        </div>
        <div class="field-group">
          <label :for="smtpPortId" class="field-label">Port (25, 465, 587, 2525)</label>
          <input
            :id="smtpPortId"
            v-model="smtpPortRaw"
            type="number"
            min="25"
            max="2525"
            class="input font-mono"
            data-testid="ext-smtp-port-input"
          />
        </div>
        <div class="field-group">
          <label :for="smtpTlsId" class="field-label">TLS Security</label>
          <select
            :id="smtpTlsId"
            v-model="smtpTlsMode"
            class="select font-mono"
            data-testid="ext-smtp-tls-select"
            @change="handleTlsModeChange"
          >
            <option :value="SMTP_TLS_MODE.STARTTLS">STARTTLS (587)</option>
            <option :value="SMTP_TLS_MODE.SMTPS">SMTPS Implicit TLS (465)</option>
          </select>
        </div>
      </div>

      <div class="ext-grid">
        <div class="field-group">
          <label :for="smtpUserId" class="field-label">SMTP Username (Optional)</label>
          <input
            :id="smtpUserId"
            v-model="smtpUsername"
            type="text"
            class="input font-mono"
            autocomplete="off"
            placeholder="alerts@example.com"
            data-testid="ext-smtp-user-input"
          />
        </div>
        <div class="field-group">
          <label :for="smtpPassId" class="field-label">SMTP Password (Write-Only)</label>
          <input
            :id="smtpPassId"
            v-model="smtpPasswordDraft"
            type="password"
            class="input font-mono"
            autocomplete="new-password"
            :placeholder="smtpPasswordConfigured ? 'Configured (leave blank to preserve)' : 'Optional SMTP password'"
            data-testid="ext-smtp-password-input"
          />
        </div>
      </div>

      <div class="ext-grid">
        <div class="field-group">
          <label :for="smtpFromId" class="field-label">From Email Address</label>
          <input
            :id="smtpFromId"
            v-model="smtpFrom"
            type="email"
            class="input font-mono"
            placeholder="alerts@example.com"
            data-testid="ext-smtp-from-input"
          />
        </div>
        <div class="field-group">
          <label :for="smtpToId" class="field-label">Recipient Emails (comma-separated)</label>
          <input
            :id="smtpToId"
            v-model="smtpToRaw"
            type="text"
            class="input font-mono"
            placeholder="oncall@example.com, sre@example.com"
            data-testid="ext-smtp-to-input"
          />
        </div>
      </div>
    </section>

    <p v-if="validationError" class="field-err" role="alert" data-testid="ext-channels-validation-err">
      {{ validationError }}
    </p>

    <div v-if="!embedded" class="save-row">
      <button
        type="button"
        class="btn btn-primary"
        data-testid="ext-channels-save-btn"
        :disabled="saving || Boolean(validationError)"
        @click="handleSaveExtended"
      >
        <span v-if="saving" class="spinner" aria-hidden="true" />
        <span>Save Slack, Discord, PagerDuty &amp; Email Channels</span>
      </button>
    </div>
  </div>
</template>

<style scoped>
.ext-stack { display: flex; flex-direction: column; gap: 16px; min-width: 0; }
.ext-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; min-width: 0; }
.smtp-grid-3 { display: grid; grid-template-columns: 2fr 1fr 1.5fr; gap: 12px; min-width: 0; }
.ext-ch-card { padding: 20px; display: flex; flex-direction: column; gap: 14px; background-color: var(--surface-2); border-radius: var(--rounded-xl); box-shadow: var(--shadow-card-specular); min-width: 0; }
.ext-ch-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; padding-bottom: 12px; border-bottom: 1px solid var(--color-border-subtle); }
.ext-head-left { display: flex; align-items: center; gap: 12px; min-width: 0; flex: 1; }
.ext-ch-icon { display: inline-flex; align-items: center; justify-content: center; width: 28px; height: 28px; flex-shrink: 0; border-radius: var(--rounded-sm); background-color: var(--bg-tonal-subtle); border: 1px solid var(--color-border-subtle); color: var(--text-secondary); }
.ext-title-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.ext-title { font-size: var(--text-title-sm); font-weight: 600; color: var(--text-primary); margin: 0; }
.clear-check { display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-caption); color: var(--text-secondary); cursor: pointer; }
.test-banner { padding: 12px 16px; border-radius: var(--rounded-lg); background-color: var(--surface-2); box-shadow: var(--shadow-card-specular); display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.notice-banner { padding: 12px 16px; border-radius: var(--rounded-lg); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.field-err { font-size: var(--text-caption); color: var(--color-status-offline); margin: 0; }
.save-row { display: flex; justify-content: flex-start; gap: 8px; flex-wrap: wrap; }
@media (max-width: 767.98px) {
  .ext-grid, .smtp-grid-3 { grid-template-columns: minmax(0, 1fr); }
}
</style>
