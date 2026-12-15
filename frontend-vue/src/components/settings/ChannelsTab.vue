<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import {
  CHANNEL_KIND,
  testNotificationChannel,
  updateWorkspaceSettings,
  type ChannelTestOutcome,
  type UpdateWorkspaceSettingsRequest,
  type WorkspaceSettingsDto,
} from '@/api/settings';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import ExtendedChannelsPanel from '@/components/settings/ExtendedChannelsPanel.vue';

const props = withDefaults(
  defineProps<{
    settings: WorkspaceSettingsDto | null;
    boundAdminCount?: number;
  }>(),
  {
    boundAdminCount: 0,
  },
);

const emit = defineEmits<{
  updated: [settings: WorkspaceSettingsDto];
}>();

const auth = useAuthStore();
const whUrlId = `ch-wh-url-${useId()}`;
const whSecId = `ch-wh-sec-${useId()}`;
const tgChatId = `ch-tg-chat-${useId()}`;
const tgTokId = `ch-tg-tok-${useId()}`;

const extendedPanelRef = ref<InstanceType<typeof ExtendedChannelsPanel> | null>(null);
const webhookUrl = ref('');
const webhookSecret = ref('');
const telegramChatId = ref('');
const telegramBotToken = ref('');
const revealWebhookSecret = ref(false);
const revealBotToken = ref(false);
const saving = ref(false);
const testingChannel = ref<typeof CHANNEL_KIND.WEBHOOK | typeof CHANNEL_KIND.TELEGRAM | null>(null);
const lastTest = ref<ChannelTestOutcome | null>(null);
const errorMessage = ref<string | null>(null);
const noticeMessage = ref<string | null>(null);

const extendedValidationError = computed<string | null>(() => {
  const val = extendedPanelRef.value?.validationError;
  return typeof val === 'string' && val.length > 0 ? val : null;
});

function wipeLocalSecrets(): void {
  webhookSecret.value = '';
  telegramBotToken.value = '';
  revealWebhookSecret.value = false;
  revealBotToken.value = false;
}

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

watch(
  () => auth.workspaceId,
  () => {
    saving.value = false;
    testingChannel.value = null;
    wipeLocalSecrets();
    extendedPanelRef.value?.wipeSecretDrafts();
    errorMessage.value = null;
    noticeMessage.value = null;
    lastTest.value = null;
  },
);

onUnmounted(() => {
  wipeLocalSecrets();
});

async function saveChannels(): Promise<void> {
  if (saving.value || extendedValidationError.value) return;
  const wsAtStart = auth.workspaceId;
  saving.value = true;
  errorMessage.value = null;
  noticeMessage.value = null;
  try {
    const nextWebhookUrl = webhookUrl.value.trim();
    const nextTelegramChatId = telegramChatId.value.trim();
    const extendedPayload = extendedPanelRef.value?.buildUpdatePayload() ?? {};
    const unifiedPayload: UpdateWorkspaceSettingsRequest = {
      ...extendedPayload,
      webhook_url: nextWebhookUrl || null,
      webhook_secret: nextWebhookUrl ? (webhookSecret.value.trim() || null) : '',
      telegram_chat_id: nextTelegramChatId || null,
      telegram_bot_token: nextTelegramChatId ? (telegramBotToken.value.trim() || null) : '',
    };
    const res = await updateWorkspaceSettings(unifiedPayload);
    if (auth.workspaceId !== wsAtStart) return;
    wipeLocalSecrets();
    extendedPanelRef.value?.wipeSecretDrafts();
    emit('updated', res.data);
    noticeMessage.value = 'All notification channel settings saved (credentials encrypted at rest).';
  } catch (err) {
    if (auth.workspaceId !== wsAtStart) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to save notification channels.';
  } finally {
    if (auth.workspaceId === wsAtStart) {
      saving.value = false;
    }
  }
}

async function runChannelTest(
  channel: typeof CHANNEL_KIND.WEBHOOK | typeof CHANNEL_KIND.TELEGRAM,
): Promise<void> {
  if (testingChannel.value) return;
  testingChannel.value = channel;
  errorMessage.value = null;
  lastTest.value = null;
  try {
    const res = await testNotificationChannel(
      channel === CHANNEL_KIND.WEBHOOK
        ? {
            channel: CHANNEL_KIND.WEBHOOK,
            ...(webhookUrl.value.trim() ? { webhook_url: webhookUrl.value.trim() } : {}),
            ...(webhookSecret.value.trim() ? { webhook_secret: webhookSecret.value.trim() } : {}),
          }
        : {
            channel: CHANNEL_KIND.TELEGRAM,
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
  <div class="ch-stack config-container">
    <div v-if="noticeMessage" class="notice-banner" role="status">{{ noticeMessage }}</div>
    <div v-if="errorMessage" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" /><span>{{ errorMessage }}</span>
    </div>

    <div v-if="lastTest" class="card test-banner" role="status">
      <StatusDot :status="lastTest.ok ? 'online' : 'failed'" :label="lastTest.ok ? 'Delivery OK' : 'Delivery Failed'" />
      <span class="font-mono">{{ lastTest.channel }} · {{ lastTest.latency_ms }} ms</span>
    </div>

    <EmptyState
      v-if="!settings"
      compact
      icon="bell"
      title="Notification channel settings unavailable"
      description="Sync workspace settings to configure alert delivery channels."
    />

    <template v-else>
      <div class="channels-grid">
        <section class="card ch-card">
          <header class="ch-head">
            <div class="ch-head-left">
              <span class="ch-card-icon" aria-hidden="true"><BaseIcon name="webhook" :size="15" /></span>
              <h2 class="card-title">Webhook (HMAC-SHA256)</h2>
            </div>
            <button
              type="button"
              class="btn btn-secondary btn-sm"
              :disabled="testingChannel !== null || !webhookUrl.trim()"
              @click="runChannelTest(CHANNEL_KIND.WEBHOOK)"
            >
              {{ testingChannel === CHANNEL_KIND.WEBHOOK ? 'Testing...' : 'Test Delivery' }}
            </button>
          </header>

          <div class="field-group">
            <label :for="whUrlId" class="field-label">Webhook Endpoint URL</label>
            <input :id="whUrlId" v-model="webhookUrl" type="url" class="input font-mono" placeholder="https://hooks.example.com/alerts" />
          </div>

          <div class="field-group">
            <label :for="whSecId" class="field-label">HMAC Signing Secret</label>
            <div class="input-secret-group">
              <input
                :id="whSecId"
                v-model="webhookSecret"
                :type="revealWebhookSecret ? 'text' : 'password'"
                class="input font-mono"
                autocomplete="off"
                placeholder="Keep masked placeholder unchanged"
              />
              <button
                type="button"
                class="input-secret-btn"
                data-testid="toggle-webhook-secret"
                :aria-pressed="revealWebhookSecret"
                :aria-label="revealWebhookSecret ? 'Hide secret' : 'Show secret'"
                @click="revealWebhookSecret = !revealWebhookSecret"
              >
                <BaseIcon :name="revealWebhookSecret ? 'eye-off' : 'eye'" :size="14" />
              </button>
            </div>
          </div>
        </section>

        <section class="card ch-card">
          <header class="ch-head">
            <div class="ch-head-left">
              <span class="ch-card-icon" aria-hidden="true"><BaseIcon name="bell" :size="15" /></span>
              <div class="ch-title-row">
                <h2 class="card-title">Telegram (Alerts &amp; Interactive 4-Eyes)</h2>
                <span
                  class="badge"
                  :class="boundAdminCount > 0 ? 'badge-agent' : 'badge-neutral'"
                  data-testid="channels-tg-bound-badge"
                >
                  {{ boundAdminCount }} Bound {{ boundAdminCount === 1 ? 'Admin' : 'Admins' }}
                </span>
                <router-link to="/settings?tab=access" class="tg-access-link">Manage UIDs</router-link>
              </div>
            </div>
            <button
              type="button"
              class="btn btn-secondary btn-sm"
              :disabled="testingChannel !== null || !telegramChatId.trim()"
              @click="runChannelTest(CHANNEL_KIND.TELEGRAM)"
            >
              {{ testingChannel === CHANNEL_KIND.TELEGRAM ? 'Testing...' : 'Test Delivery' }}
            </button>
          </header>

          <div class="field-group">
            <label :for="tgChatId" class="field-label">Telegram Chat ID</label>
            <input :id="tgChatId" v-model="telegramChatId" type="text" class="input font-mono" placeholder="-1001234567890" />
          </div>

          <div class="field-group">
            <label :for="tgTokId" class="field-label">Bot Token</label>
            <div class="input-secret-group">
              <input
                :id="tgTokId"
                v-model="telegramBotToken"
                :type="revealBotToken ? 'text' : 'password'"
                class="input font-mono"
                autocomplete="off"
                placeholder="Keep masked placeholder unchanged"
              />
              <button
                type="button"
                class="input-secret-btn"
                data-testid="toggle-telegram-token"
                :aria-pressed="revealBotToken"
                :aria-label="revealBotToken ? 'Hide secret' : 'Show secret'"
                @click="revealBotToken = !revealBotToken"
              >
                <BaseIcon :name="revealBotToken ? 'eye-off' : 'eye'" :size="14" />
              </button>
            </div>
          </div>
        </section>
      </div>

      <ExtendedChannelsPanel
        ref="extendedPanelRef"
        :settings="settings"
        embedded
        @updated="emit('updated', $event)"
      />

      <div class="sticky-save-bar" data-testid="channels-sticky-save-bar">
        <span class="sticky-save-copy">
          Saves Webhook, Telegram, Slack, Discord, PagerDuty &amp; Email channel settings atomically.
        </span>
        <button
          type="button"
          class="btn btn-primary"
          data-testid="save-channels-btn"
          :disabled="saving || Boolean(extendedValidationError)"
          @click="saveChannels"
        >
          <span v-if="saving" class="spinner" aria-hidden="true" />
          <span>Save Channel Settings</span>
        </button>
      </div>
    </template>
  </div>
</template>

<style scoped>
.ch-stack { display: flex; flex-direction: column; gap: 16px; min-width: 0; }
.channels-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; min-width: 0; }
.ch-card {
  padding: 20px;
  display: flex;
  flex-direction: column;
  gap: 16px;
  background-color: var(--surface-2);
  border-radius: var(--rounded-xl);
  box-shadow: var(--shadow-card-specular);
  min-width: 0;
}
.ch-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; padding-bottom: 12px; border-bottom: 1px solid var(--color-border-subtle); }
.ch-head-left { display: flex; align-items: center; gap: 12px; min-width: 0; flex: 1; }
.ch-card-icon {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 28px;
  height: 28px;
  flex-shrink: 0;
  border-radius: var(--rounded-sm);
  background-color: var(--bg-tonal-subtle);
  border: 1px solid var(--color-border-subtle);
  color: var(--text-secondary);
}
.ch-title-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.tg-access-link { font-size: var(--text-caption); color: var(--color-primary); text-decoration: underline; }
.card-title { font-size: var(--text-title-sm); font-weight: 600; color: var(--text-primary); }
.test-banner { padding: 12px 16px; border-radius: var(--rounded-lg); background-color: var(--surface-2); box-shadow: var(--shadow-card-specular); display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.notice-banner { padding: 12px 16px; border-radius: var(--rounded-lg); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); box-shadow: var(--shadow-card-specular); font-size: var(--text-caption); }
.sticky-save-bar {
  position: sticky;
  bottom: 0;
  z-index: 20;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  padding: 12px 16px;
  border-radius: var(--rounded-lg);
  background-color: var(--bg-hud-translucent);
  border: 1px solid var(--color-border-subtle);
  -webkit-backdrop-filter: blur(12px);
  backdrop-filter: blur(12px);
}
.sticky-save-copy { font-size: var(--text-caption); color: var(--text-secondary); }
@media (max-width: 767.98px) {
  .channels-grid { grid-template-columns: minmax(0, 1fr); }
}
</style>
