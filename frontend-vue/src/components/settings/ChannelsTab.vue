<script setup lang="ts">
import { ref, useId, watch } from 'vue';
import {
  testNotificationChannel,
  updateWorkspaceSettings,
  type ChannelTestOutcome,
  type WorkspaceSettingsDto,
} from '@/api/settings';
import StatusDot from '@/components/common/StatusDot.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';

const props = defineProps<{
  settings: WorkspaceSettingsDto | null;
}>();

const emit = defineEmits<{
  updated: [settings: WorkspaceSettingsDto];
}>();

const whUrlId = `ch-wh-url-${useId()}`;
const whSecId = `ch-wh-sec-${useId()}`;
const tgChatId = `ch-tg-chat-${useId()}`;
const tgTokId = `ch-tg-tok-${useId()}`;

const webhookUrl = ref('');
const webhookSecret = ref('');
const telegramChatId = ref('');
const telegramBotToken = ref('');
const saving = ref(false);
const testingChannel = ref<'webhook' | 'telegram' | null>(null);
const lastTest = ref<ChannelTestOutcome | null>(null);
const errorMessage = ref<string | null>(null);
const noticeMessage = ref<string | null>(null);

watch(
  () => props.settings,
  (s) => {
    if (!s) return;
    webhookUrl.value = s.webhook_url ?? '';
    webhookSecret.value = s.webhook_secret_masked ?? '';
    telegramChatId.value = s.telegram_chat_id ?? '';
    telegramBotToken.value = s.telegram_bot_token_masked ?? '';
  },
  { immediate: true },
);

async function saveChannels(): Promise<void> {
  if (saving.value) return;
  saving.value = true;
  errorMessage.value = null;
  noticeMessage.value = null;
  try {
    const nextWebhookUrl = webhookUrl.value.trim();
    const nextTelegramChatId = telegramChatId.value.trim();
    const res = await updateWorkspaceSettings({
      webhook_url: nextWebhookUrl || null,
      webhook_secret: nextWebhookUrl ? (webhookSecret.value.trim() || null) : '',
      telegram_chat_id: nextTelegramChatId || null,
      telegram_bot_token: nextTelegramChatId ? (telegramBotToken.value.trim() || null) : '',
    });
    emit('updated', res.data);
    noticeMessage.value = 'Notification channel settings saved (masked secrets preserved when unchanged).';
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to save notification channels.';
  } finally {
    saving.value = false;
  }
}

async function runChannelTest(channel: 'webhook' | 'telegram'): Promise<void> {
  if (testingChannel.value) return;
  testingChannel.value = channel;
  errorMessage.value = null;
  lastTest.value = null;
  try {
    const res = await testNotificationChannel(
      channel === 'webhook'
        ? {
            channel: 'webhook',
            ...(webhookUrl.value.trim() ? { webhook_url: webhookUrl.value.trim() } : {}),
            ...(webhookSecret.value.trim() ? { webhook_secret: webhookSecret.value.trim() } : {}),
          }
        : {
            channel: 'telegram',
            ...(telegramChatId.value.trim() ? { telegram_chat_id: telegramChatId.value.trim() } : {}),
            ...(telegramBotToken.value.trim() ? { telegram_bot_token: telegramBotToken.value.trim() } : {}),
          },
    );
    lastTest.value = res.data;
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : `${channel} test delivery failed.`;
  } finally {
    testingChannel.value = null;
  }
}
</script>

<template>
  <div class="ch-stack">
    <div v-if="noticeMessage" class="notice-banner" role="status">{{ noticeMessage }}</div>
    <div v-if="errorMessage" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" /><span>{{ errorMessage }}</span>
    </div>

    <div v-if="lastTest" class="card test-banner" role="status">
      <StatusDot :status="lastTest.ok ? 'online' : 'failed'" :label="lastTest.ok ? 'Delivery OK' : 'Delivery Failed'" />
      <span class="font-mono">{{ lastTest.channel }} · {{ lastTest.latency_ms }} ms</span>
    </div>

    <div class="channels-grid">
      <section class="card ch-card">
        <header class="ch-head">
          <div>
            <h2 class="card-title">Webhook (HMAC-SHA256)</h2>
            <p class="helper-copy">SSRF-hardened outbound delivery signed via <code>X-Signature-256</code>.</p>
          </div>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            :disabled="testingChannel !== null || !webhookUrl.trim()"
            @click="runChannelTest('webhook')"
          >
            {{ testingChannel === 'webhook' ? 'Testing...' : 'Test Delivery' }}
          </button>
        </header>

        <div class="field-group">
          <label :for="whUrlId" class="field-label">Webhook Endpoint URL</label>
          <input :id="whUrlId" v-model="webhookUrl" type="url" class="input font-mono" placeholder="https://hooks.example.com/alerts" />
        </div>

        <div class="field-group">
          <label :for="whSecId" class="field-label">HMAC Signing Secret</label>
          <input :id="whSecId" v-model="webhookSecret" type="text" class="input font-mono" autocomplete="off" />
          <span class="helper-copy">Leave masked placeholder (e.g. <code>****abcd</code>) unchanged to keep stored secret.</span>
        </div>
      </section>

      <section class="card ch-card">
        <header class="ch-head">
          <div>
            <h2 class="card-title">Telegram (One-Way Alerts)</h2>
            <p class="helper-copy">Bot API delivery to workspace channel or group chat.</p>
          </div>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            :disabled="testingChannel !== null || !telegramChatId.trim()"
            @click="runChannelTest('telegram')"
          >
            {{ testingChannel === 'telegram' ? 'Testing...' : 'Test Delivery' }}
          </button>
        </header>

        <div class="field-group">
          <label :for="tgChatId" class="field-label">Telegram Chat ID</label>
          <input :id="tgChatId" v-model="telegramChatId" type="text" class="input font-mono" placeholder="-1001234567890" />
        </div>

        <div class="field-group">
          <label :for="tgTokId" class="field-label">Bot Token</label>
          <input :id="tgTokId" v-model="telegramBotToken" type="text" class="input font-mono" autocomplete="off" />
          <span class="helper-copy">Leave masked placeholder unchanged to keep stored bot token.</span>
        </div>
      </section>
    </div>

    <div class="save-row">
      <button
        type="button"
        class="btn btn-primary btn-sm"
        data-testid="save-channels-btn"
        :disabled="saving"
        @click="saveChannels"
      >
        <span v-if="saving" class="spinner" aria-hidden="true" />
        <span>Save Channel Settings</span>
      </button>
    </div>
  </div>
</template>

<style scoped>
.ch-stack { display: flex; flex-direction: column; gap: 14px; min-width: 0; }
.channels-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; min-width: 0; }
.ch-card { padding: 18px; display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.ch-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 8px; flex-wrap: wrap; padding-bottom: 10px; border-bottom: 1px solid var(--color-border-subtle); }
.card-title { font-size: var(--text-title-sm); font-weight: 600; }
.helper-copy { font-size: 11px; color: var(--text-muted); overflow-wrap: anywhere; }
.test-banner { padding: 10px 14px; display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
.notice-banner { padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.save-row { display: flex; justify-content: flex-start; }
@media (max-width: 767.98px) {
  .channels-grid { grid-template-columns: 1fr; }
}
</style>
