<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import {
  ALERT_METRICS,
  ALERT_OPERATORS,
  ALERT_SEVERITIES,
  MAX_WINDOW_SECS,
  MIN_WINDOW_SECS,
  createAlertRule,
  updateAlertRule,
  type AlertOperator,
  type AlertRuleDto,
  type AlertSeverity,
  type MetricKind,
  type NotifyChannelConfig,
} from '@/api/alerts';
import type { HostSummaryDto } from '@/api/hosts';
import BaseIcon from '@/components/common/BaseIcon.vue';
import { alertMetricLabel, alertOperatorSymbol, capitalizeLabel } from '@/utils/format';
import { MODAL_SELECT_UI } from '@/utils/selectUi';

const props = defineProps<{
  open: boolean;
  rule: AlertRuleDto | null;
  hosts: HostSummaryDto[];
}>();

const emit = defineEmits<{
  close: [];
  saved: [];
}>();

const titleId = `rule-title-${useId()}`;
const nameId = `rule-name-${useId()}`;
const metricId = `rule-metric-${useId()}`;
const opId = `rule-op-${useId()}`;
const thresholdId = `rule-thresh-${useId()}`;
const windowId = `rule-win-${useId()}`;
const sevId = `rule-sev-${useId()}`;
const nodeId = `rule-node-${useId()}`;
const silenceId = `rule-silence-${useId()}`;
const webhookUrlId = `rule-wh-url-${useId()}`;
const webhookSecId = `rule-wh-sec-${useId()}`;
const tgChatId = `rule-tg-chat-${useId()}`;
const tgTokId = `rule-tg-tok-${useId()}`;

const name = ref('');
const metricName = ref<MetricKind>('cpu_pct');
const operator = ref<AlertOperator>('gt');
const thresholdRaw = ref('85');
const windowRaw = ref('60');
const severity = ref<AlertSeverity>('warning');
const targetNodeId = ref('');
const silencedUntilLocal = ref('');
const enabled = ref(true);
const webhookEnabled = ref(true);
const webhookUrl = ref('');
const webhookSecret = ref('');
const telegramEnabled = ref(false);
const telegramChat = ref('');
const telegramToken = ref('');
const revealWebhookSecret = ref(false);
const revealBotToken = ref(false);
const submitting = ref(false);
const errorMessage = ref<string | null>(null);

const ALL_NODES_VALUE = '__all__';

const metricItems = ALERT_METRICS.map((m) => ({
  label: alertMetricLabel(m),
  value: m,
}));

const operatorItems = ALERT_OPERATORS.map((op) => ({
  label: `${alertOperatorSymbol(op)} (${op})`,
  value: op,
}));

const severityItems = ALERT_SEVERITIES.map((s) => ({
  label: capitalizeLabel(s),
  value: s,
}));

const targetNodeItems = computed(() => [
  { label: 'All Workspace Nodes', value: ALL_NODES_VALUE },
  ...props.hosts.map((h) => ({ label: h.hostname, value: h.id })),
]);

const targetNodeModel = computed({
  get: () => targetNodeId.value || ALL_NODES_VALUE,
  set: (val: string) => {
    targetNodeId.value = val === ALL_NODES_VALUE ? '' : val;
  },
});

function toLocalDatetimeInput(iso: string | null): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function populateFromRule(rule: AlertRuleDto | null): void {
  errorMessage.value = null;
  revealWebhookSecret.value = false;
  revealBotToken.value = false;
  if (!rule) {
    name.value = '';
    metricName.value = 'cpu_pct';
    operator.value = 'gt';
    thresholdRaw.value = '85';
    windowRaw.value = '60';
    severity.value = 'warning';
    targetNodeId.value = '';
    silencedUntilLocal.value = '';
    enabled.value = true;
    webhookEnabled.value = true;
    webhookUrl.value = '';
    webhookSecret.value = '';
    telegramEnabled.value = false;
    telegramChat.value = '';
    telegramToken.value = '';
    return;
  }
  name.value = rule.name;
  metricName.value = rule.metric_name;
  operator.value = rule.operator;
  thresholdRaw.value = String(rule.threshold);
  windowRaw.value = String(rule.window_secs);
  severity.value = rule.severity;
  targetNodeId.value = rule.target_scope?.node_id ?? '';
  silencedUntilLocal.value = toLocalDatetimeInput(rule.silenced_until);
  enabled.value = rule.enabled;

  const wh = rule.notify_channels.find((c) => c === 'webhook' || (typeof c === 'object' && c.kind === 'webhook'));
  webhookEnabled.value = Boolean(wh);
  webhookUrl.value = typeof wh === 'object' ? (wh.url ?? '') : '';
  webhookSecret.value = typeof wh === 'object' ? (wh.secret ?? '') : '';

  const tg = rule.notify_channels.find((c) => c === 'telegram' || (typeof c === 'object' && c.kind === 'telegram'));
  telegramEnabled.value = Boolean(tg);
  telegramChat.value = typeof tg === 'object' ? (tg.chat_id ?? '') : '';
  telegramToken.value = typeof tg === 'object' ? (tg.bot_token ?? '') : '';
}

const validationError = computed(() => {
  const trimmedName = name.value.trim();
  if (!trimmedName || trimmedName.length > 128) return 'Rule name must be 1 to 128 characters.';
  const t = Number(thresholdRaw.value);
  if (String(thresholdRaw.value).trim() === '' || !Number.isFinite(t)) return 'Threshold must be a finite number.';
  const w = Number(windowRaw.value);
  if (!Number.isInteger(w) || w < MIN_WINDOW_SECS || w > MAX_WINDOW_SECS) {
    return `Window seconds must be an integer between ${MIN_WINDOW_SECS} and ${MAX_WINDOW_SECS}.`;
  }
  return null;
});

function buildChannels(): NotifyChannelConfig[] {
  const out: NotifyChannelConfig[] = [];
  if (webhookEnabled.value) {
    out.push(
      webhookUrl.value.trim()
        ? {
            kind: 'webhook',
            url: webhookUrl.value.trim(),
            ...(webhookSecret.value.trim() ? { secret: webhookSecret.value.trim() } : {}),
          }
        : 'webhook',
    );
  }
  if (telegramEnabled.value) {
    out.push(
      telegramChat.value.trim()
        ? {
            kind: 'telegram',
            chat_id: telegramChat.value.trim(),
            ...(telegramToken.value.trim() ? { bot_token: telegramToken.value.trim() } : {}),
          }
        : 'telegram',
    );
  }
  return out;
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open && !submitting.value) {
    event.preventDefault();
    emit('close');
  }
}

watch(
  [() => props.open, () => props.rule],
  ([isOpen, r]) => {
    if (isOpen) {
      populateFromRule(r);
      window.addEventListener('keydown', onKeydown);
    } else {
      window.removeEventListener('keydown', onKeydown);
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown);
});

async function submitRule(): Promise<void> {
  if (validationError.value || submitting.value) return;
  submitting.value = true;
  errorMessage.value = null;
  const silencedIso = silencedUntilLocal.value.trim()
    ? new Date(silencedUntilLocal.value.trim()).toISOString()
    : null;
  const nextScope = { ...(props.rule?.target_scope ?? {}) };
  if (targetNodeId.value) {
    nextScope.node_id = targetNodeId.value;
  } else {
    delete nextScope.node_id;
  }
  const payload = {
    name: name.value.trim(),
    metric_name: metricName.value,
    operator: operator.value,
    threshold: Number(thresholdRaw.value),
    window_secs: Number(windowRaw.value),
    severity: severity.value,
    target_scope: nextScope,
    notify_channels: buildChannels(),
    silenced_until: silencedIso,
    enabled: enabled.value,
  };
  try {
    if (props.rule) {
      await updateAlertRule(props.rule.id, payload);
    } else {
      await createAlertRule(payload);
    }
    emit('saved');
    emit('close');
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to save alert rule.';
  } finally {
    submitting.value = false;
  }
}
</script>

<template>
  <Teleport to="body">
    <div v-if="open" class="modal-backdrop" @click.self="!submitting && emit('close')">
      <section class="modal-dialog rule-dialog" role="dialog" aria-modal="true" :aria-labelledby="titleId">
        <header class="modal-head">
          <h2 :id="titleId" class="modal-title">{{ rule ? 'Edit Alert Rule' : 'Create Alert Rule' }}</h2>
          <button type="button" class="btn btn-ghost btn-xs icon-btn" aria-label="Close modal" @click="emit('close')">
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div v-if="errorMessage" class="alert-banner modal-alert" role="alert">
          <BaseIcon name="alert-circle" :size="16" />
          <span>{{ errorMessage }}</span>
        </div>

        <form class="rule-form" @submit.prevent="submitRule">
          <div class="field-group">
            <label :for="nameId" class="field-label">Rule Name</label>
            <input :id="nameId" v-model="name" type="text" class="input" maxlength="128" placeholder="High Node CPU" required />
          </div>

          <div class="form-grid-2">
            <div class="field-group">
              <label :for="metricId" class="field-label">Metric</label>
              <USelect
                :id="metricId"
                v-model="metricName"
                :items="metricItems"
                value-key="value"
                label-key="label"
                size="sm"
                class="w-full"
                :ui="{ ...MODAL_SELECT_UI }"
                aria-label="Metric"
              />
            </div>
            <div class="field-group">
              <label :for="opId" class="field-label">Operator</label>
              <USelect
                :id="opId"
                v-model="operator"
                :items="operatorItems"
                value-key="value"
                label-key="label"
                size="sm"
                class="w-full font-mono"
                :ui="{ ...MODAL_SELECT_UI }"
                aria-label="Operator"
              />
            </div>
          </div>

          <div class="form-grid-3">
            <div class="field-group">
              <label :for="thresholdId" class="field-label">Threshold</label>
              <input :id="thresholdId" v-model="thresholdRaw" type="number" step="any" class="input font-mono" />
            </div>
            <div class="field-group">
              <label :for="windowId" class="field-label">Window</label>
              <div class="input-unit-group">
                <input
                  :id="windowId"
                  v-model="windowRaw"
                  data-testid="rule-window-input"
                  type="number"
                  :min="MIN_WINDOW_SECS"
                  :max="MAX_WINDOW_SECS"
                  step="1"
                  class="input font-mono text-right"
                  :aria-invalid="Boolean(validationError)"
                />
                <span class="input-unit-addon">s</span>
              </div>
            </div>
            <div class="field-group">
              <label :for="sevId" class="field-label">Severity</label>
              <USelect
                :id="sevId"
                v-model="severity"
                :items="severityItems"
                value-key="value"
                label-key="label"
                size="sm"
                class="w-full"
                :ui="{ ...MODAL_SELECT_UI }"
                aria-label="Severity"
              />
            </div>
          </div>

          <div class="form-grid-2">
            <div class="field-group">
              <label :for="nodeId" class="field-label">Node Scope</label>
              <USelectMenu
                :id="nodeId"
                v-model="targetNodeModel"
                :items="targetNodeItems"
                value-key="value"
                label-key="label"
                size="sm"
                class="w-full"
                :ui="{ ...MODAL_SELECT_UI }"
                aria-label="Node Scope"
              />
            </div>
            <div class="field-group">
              <label :for="silenceId" class="field-label">Silenced Until</label>
              <div class="silence-row">
                <input :id="silenceId" v-model="silencedUntilLocal" type="datetime-local" class="input font-mono" />
                <button v-if="silencedUntilLocal" type="button" class="btn btn-secondary" @click="silencedUntilLocal = ''">
                  Clear
                </button>
              </div>
            </div>
          </div>

          <div class="channels-box">
            <span class="field-label">Notification Channels</span>
            <label class="switch-card">
              <span>Webhook (HMAC-SHA256)</span>
              <input v-model="webhookEnabled" type="checkbox" class="ui-switch" />
            </label>
            <div v-if="webhookEnabled" class="sub-fields" data-testid="rule-webhook-override-fields">
              <label :for="webhookUrlId" class="field-label">Inline Webhook URL Override (Optional)</label>
              <input
                :id="webhookUrlId"
                v-model="webhookUrl"
                type="url"
                class="input font-mono"
                placeholder="https://hooks.example.com/alerts (blank uses workspace default)"
              />
              <label :for="webhookSecId" class="field-label">Webhook Secret (Optional)</label>
              <div class="input-secret-group">
                <input
                  :id="webhookSecId"
                  v-model="webhookSecret"
                  :type="revealWebhookSecret ? 'text' : 'password'"
                  class="input font-mono"
                  autocomplete="off"
                  :placeholder="rule ? 'Keep masked placeholder unchanged' : 'Optional HMAC signing secret'"
                />
                <button
                  type="button"
                  class="input-secret-btn"
                  data-testid="toggle-rule-webhook-secret"
                  :aria-pressed="revealWebhookSecret"
                  :aria-label="revealWebhookSecret ? 'Hide secret' : 'Show secret'"
                  @click="revealWebhookSecret = !revealWebhookSecret"
                >
                  <BaseIcon :name="revealWebhookSecret ? 'eye-off' : 'eye'" :size="14" />
                </button>
              </div>
            </div>

            <label class="switch-card">
              <span>Telegram</span>
              <input v-model="telegramEnabled" type="checkbox" class="ui-switch" />
            </label>
            <div v-if="telegramEnabled" class="sub-fields" data-testid="rule-telegram-override-fields">
              <label :for="tgChatId" class="field-label">Telegram Chat ID Override (Optional)</label>
              <input
                :id="tgChatId"
                v-model="telegramChat"
                type="text"
                class="input font-mono"
                placeholder="-1001234567890 (blank uses workspace default)"
              />
              <label :for="tgTokId" class="field-label">Bot Token (Optional)</label>
              <div class="input-secret-group">
                <input
                  :id="tgTokId"
                  v-model="telegramToken"
                  :type="revealBotToken ? 'text' : 'password'"
                  class="input font-mono"
                  autocomplete="off"
                  :placeholder="rule ? 'Keep masked placeholder unchanged' : 'Optional Telegram bot token'"
                />
                <button
                  type="button"
                  class="input-secret-btn"
                  data-testid="toggle-rule-telegram-token"
                  :aria-pressed="revealBotToken"
                  :aria-label="revealBotToken ? 'Hide secret' : 'Show secret'"
                  @click="revealBotToken = !revealBotToken"
                >
                  <BaseIcon :name="revealBotToken ? 'eye-off' : 'eye'" :size="14" />
                </button>
              </div>
            </div>
          </div>

          <label class="switch-card">
            <span>Rule Enabled</span>
            <input v-model="enabled" type="checkbox" class="ui-switch" />
          </label>

          <p v-if="validationError" class="field-err" role="alert">{{ validationError }}</p>

          <div class="modal-actions">
            <button type="button" class="btn btn-secondary" :disabled="submitting" @click="emit('close')">Cancel</button>
            <button type="submit" class="btn btn-primary" :disabled="submitting || Boolean(validationError)">
              <span v-if="submitting" class="spinner" aria-hidden="true" />
              <span>{{ rule ? 'Save Rule' : 'Create Rule' }}</span>
            </button>
          </div>
        </form>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.rule-dialog { width: min(600px, 95vw); }
.modal-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.modal-alert { margin-top: 12px; }
.rule-form { margin-top: 16px; display: flex; flex-direction: column; gap: 12px; }
.form-grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.form-grid-3 { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; }
.silence-row { display: flex; align-items: center; gap: 8px; }
.channels-box { display: flex; flex-direction: column; gap: 8px; padding: 12px; border: 1px solid var(--color-border-subtle); border-radius: var(--rounded-md); background-color: var(--bg-surface); }
.sub-fields { display: flex; flex-direction: column; gap: 8px; padding-left: 12px; }
.field-err { font-size: var(--text-caption); color: var(--color-status-offline); }
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
@media (max-width: 767.98px) {
  .form-grid-2, .form-grid-3 { grid-template-columns: 1fr; }
}
</style>
