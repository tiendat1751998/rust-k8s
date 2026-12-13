<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import {
  ALERT_METRICS,
  ALERT_OPERATORS,
  ALERT_SEVERITIES,
  DEFAULT_RESOLVE_CONSECUTIVE_CYCLES,
  MAX_ESCALATION_MINS,
  MAX_RESOLVE_CONSECUTIVE_CYCLES,
  MAX_WINDOW_SECS,
  MIN_ESCALATION_MINS,
  MIN_RESOLVE_CONSECUTIVE_CYCLES,
  MIN_WINDOW_SECS,
  alertMetricDisplayLabel,
  createAlertRule,
  dryRunAlertRule,
  listAlertPresets,
  updateAlertRule,
  validatePagerDutyRoutingKey,
  type AlertOperator,
  type AlertRuleDryRunResultDto,
  type AlertRuleDto,
  type AlertRulePresetDto,
  type AlertSeverity,
  type MetricKind,
  type NotifyChannelConfig,
} from '@/api/alerts';
import type { HostSummaryDto } from '@/api/hosts';
import { CHANNEL_KIND, type ChannelKind } from '@/api/settings';
import BaseIcon from '@/components/common/BaseIcon.vue';
import { alertOperatorSymbol, capitalizeLabel, isAbortError } from '@/utils/format';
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
const pdKeyId = `rule-pd-key-${useId()}`;
const resolveCyclesId = `rule-resolve-cycles-${useId()}`;
const escMinsId = `rule-esc-mins-${useId()}`;

const ESCALATION_CHANNEL_OPTIONS: ReadonlyArray<{ kind: ChannelKind; label: string }> = [
  { kind: CHANNEL_KIND.WEBHOOK, label: 'Webhook' },
  { kind: CHANNEL_KIND.TELEGRAM, label: 'Telegram' },
  { kind: CHANNEL_KIND.SLACK, label: 'Slack' },
  { kind: CHANNEL_KIND.DISCORD, label: 'Discord' },
  { kind: CHANNEL_KIND.EMAIL, label: 'Email (SMTP)' },
  { kind: CHANNEL_KIND.PAGERDUTY, label: 'PagerDuty' },
];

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
const slackEnabled = ref(false);
const discordEnabled = ref(false);
const emailEnabled = ref(false);
const pagerdutyEnabled = ref(false);
const pagerdutyRoutingKey = ref('');
const revealPagerDutyKey = ref(false);
const resolveCyclesRaw = ref(String(DEFAULT_RESOLVE_CONSECUTIVE_CYCLES));
const notifyOnResolve = ref(true);
const escalationAfterMinsRaw = ref('');
const escalationWebhook = ref(false);
const escalationTelegram = ref(false);
const escalationSlack = ref(false);
const escalationDiscord = ref(false);
const escalationEmail = ref(false);
const escalationPagerDuty = ref(false);
const revealWebhookSecret = ref(false);
const revealBotToken = ref(false);
const submitting = ref(false);
const errorMessage = ref<string | null>(null);

const presets = ref<AlertRulePresetDto[]>([]);
const loadingPresets = ref(false);
const dryRunning = ref(false);
const dryRunResult = ref<AlertRuleDryRunResultDto | null>(null);
const dryRunError = ref<string | null>(null);
let presetCtrl: AbortController | null = null;
let dryRunCtrl: AbortController | null = null;

const ALL_NODES_VALUE = '__all__';

const metricItems = ALERT_METRICS.map((m) => ({
  label: alertMetricDisplayLabel(m),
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

function entryMatchesChannelKind(entry: unknown, channelKind: ChannelKind): boolean {
  if (entry === channelKind) return true;
  return (
    typeof entry === 'object' &&
    entry !== null &&
    'kind' in entry &&
    (entry as { kind?: unknown }).kind === channelKind
  );
}

function getEscalationToggle(channelKind: ChannelKind): boolean {
  if (channelKind === CHANNEL_KIND.WEBHOOK) return escalationWebhook.value;
  if (channelKind === CHANNEL_KIND.TELEGRAM) return escalationTelegram.value;
  if (channelKind === CHANNEL_KIND.SLACK) return escalationSlack.value;
  if (channelKind === CHANNEL_KIND.DISCORD) return escalationDiscord.value;
  if (channelKind === CHANNEL_KIND.PAGERDUTY) return escalationPagerDuty.value;
  return escalationEmail.value;
}

function setEscalationToggle(channelKind: ChannelKind, checked: boolean): void {
  if (channelKind === CHANNEL_KIND.WEBHOOK) escalationWebhook.value = checked;
  else if (channelKind === CHANNEL_KIND.TELEGRAM) escalationTelegram.value = checked;
  else if (channelKind === CHANNEL_KIND.SLACK) escalationSlack.value = checked;
  else if (channelKind === CHANNEL_KIND.DISCORD) escalationDiscord.value = checked;
  else if (channelKind === CHANNEL_KIND.PAGERDUTY) escalationPagerDuty.value = checked;
  else escalationEmail.value = checked;
}

function clearEscalation(): void {
  escalationAfterMinsRaw.value = '';
  escalationWebhook.value = false;
  escalationTelegram.value = false;
  escalationSlack.value = false;
  escalationDiscord.value = false;
  escalationEmail.value = false;
  escalationPagerDuty.value = false;
}

function populateFromRule(rule: AlertRuleDto | null): void {
  errorMessage.value = null;
  dryRunResult.value = null;
  dryRunError.value = null;
  revealWebhookSecret.value = false;
  revealBotToken.value = false;
  revealPagerDutyKey.value = false;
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
    resolveCyclesRaw.value = String(DEFAULT_RESOLVE_CONSECUTIVE_CYCLES);
    notifyOnResolve.value = true;
    webhookEnabled.value = true;
    webhookUrl.value = '';
    webhookSecret.value = '';
    telegramEnabled.value = false;
    telegramChat.value = '';
    telegramToken.value = '';
    slackEnabled.value = false;
    discordEnabled.value = false;
    emailEnabled.value = false;
    pagerdutyEnabled.value = false;
    pagerdutyRoutingKey.value = '';
    clearEscalation();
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
  resolveCyclesRaw.value = String(rule.resolve_consecutive_cycles ?? DEFAULT_RESOLVE_CONSECUTIVE_CYCLES);
  notifyOnResolve.value = rule.notify_on_resolve ?? true;

  const wh = rule.notify_channels.find((c) => entryMatchesChannelKind(c, CHANNEL_KIND.WEBHOOK));
  webhookEnabled.value = Boolean(wh);
  webhookUrl.value = typeof wh === 'object' && 'url' in wh ? (wh.url ?? '') : '';
  webhookSecret.value = typeof wh === 'object' && 'secret' in wh ? (wh.secret ?? '') : '';

  const tg = rule.notify_channels.find((c) => entryMatchesChannelKind(c, CHANNEL_KIND.TELEGRAM));
  telegramEnabled.value = Boolean(tg);
  telegramChat.value = typeof tg === 'object' && 'chat_id' in tg ? (tg.chat_id ?? '') : '';
  telegramToken.value = typeof tg === 'object' && 'bot_token' in tg ? (tg.bot_token ?? '') : '';

  const pd = rule.notify_channels.find((c) => entryMatchesChannelKind(c, CHANNEL_KIND.PAGERDUTY));
  pagerdutyEnabled.value = Boolean(pd);
  pagerdutyRoutingKey.value =
    typeof pd === 'object' && 'routing_key' in pd ? (pd.routing_key ?? '') : '';

  slackEnabled.value = rule.notify_channels.some((c) => entryMatchesChannelKind(c, CHANNEL_KIND.SLACK));
  discordEnabled.value = rule.notify_channels.some((c) => entryMatchesChannelKind(c, CHANNEL_KIND.DISCORD));
  emailEnabled.value = rule.notify_channels.some((c) => entryMatchesChannelKind(c, CHANNEL_KIND.EMAIL));

  escalationAfterMinsRaw.value =
    rule.escalation_after_mins !== null && rule.escalation_after_mins !== undefined
      ? String(rule.escalation_after_mins)
      : '';
  const escList = Array.isArray(rule.escalation_channels) ? rule.escalation_channels : [];
  escalationWebhook.value = escList.some((c) => entryMatchesChannelKind(c, CHANNEL_KIND.WEBHOOK));
  escalationTelegram.value = escList.some((c) => entryMatchesChannelKind(c, CHANNEL_KIND.TELEGRAM));
  escalationSlack.value = escList.some((c) => entryMatchesChannelKind(c, CHANNEL_KIND.SLACK));
  escalationDiscord.value = escList.some((c) => entryMatchesChannelKind(c, CHANNEL_KIND.DISCORD));
  escalationEmail.value = escList.some((c) => entryMatchesChannelKind(c, CHANNEL_KIND.EMAIL));
  escalationPagerDuty.value = escList.some((c) => entryMatchesChannelKind(c, CHANNEL_KIND.PAGERDUTY));
}

function applyPreset(preset: AlertRulePresetDto): void {
  name.value = preset.name;
  metricName.value = preset.metric_name;
  operator.value = preset.operator;
  thresholdRaw.value = String(preset.threshold);
  windowRaw.value = String(preset.window_secs);
  severity.value = preset.severity;
  dryRunResult.value = null;
  dryRunError.value = null;
}

async function loadPresets(): Promise<void> {
  presetCtrl?.abort();
  const ctrl = new AbortController();
  presetCtrl = ctrl;
  loadingPresets.value = true;
  try {
    const res = await listAlertPresets(ctrl.signal);
    if (!ctrl.signal.aborted) {
      presets.value = Array.isArray(res.data) ? res.data : [];
    }
  } catch (err) {
    if (!isAbortError(err)) presets.value = [];
  } finally {
    if (presetCtrl === ctrl) loadingPresets.value = false;
  }
}

function findExistingEscalationChannels(channelKind: ChannelKind): unknown[] {
  const list = Array.isArray(props.rule?.escalation_channels) ? props.rule.escalation_channels : [];
  return list.filter(
    (c) => typeof c === 'object' && c !== null && entryMatchesChannelKind(c, channelKind),
  );
}

function buildEscalationChannels(): unknown[] {
  const out: unknown[] = [];
  for (const opt of ESCALATION_CHANNEL_OPTIONS) {
    if (getEscalationToggle(opt.kind)) {
      const existing = findExistingEscalationChannels(opt.kind);
      if (existing.length > 0) out.push(...existing);
      else out.push(opt.kind);
    }
  }
  return out;
}

const hasAnyEscalationInput = computed<boolean>(
  () => String(escalationAfterMinsRaw.value ?? '').trim() !== '' || buildEscalationChannels().length > 0,
);

const validationError = computed(() => {
  const trimmedName = name.value.trim();
  if (!trimmedName || trimmedName.length > 128) return 'Rule name must be 1 to 128 characters.';
  const t = Number(thresholdRaw.value);
  if (String(thresholdRaw.value).trim() === '' || !Number.isFinite(t)) return 'Threshold must be a finite number.';
  const w = Number(windowRaw.value);
  if (!Number.isInteger(w) || w < MIN_WINDOW_SECS || w > MAX_WINDOW_SECS) {
    return `Window seconds must be an integer between ${MIN_WINDOW_SECS} and ${MAX_WINDOW_SECS}.`;
  }
  const rc = Number(resolveCyclesRaw.value);
  if (
    !Number.isInteger(rc) ||
    rc < MIN_RESOLVE_CONSECUTIVE_CYCLES ||
    rc > MAX_RESOLVE_CONSECUTIVE_CYCLES
  ) {
    return `Auto-resolve consecutive cycles must be an integer between ${MIN_RESOLVE_CONSECUTIVE_CYCLES} and ${MAX_RESOLVE_CONSECUTIVE_CYCLES}.`;
  }
  if (pagerdutyEnabled.value && pagerdutyRoutingKey.value.trim()) {
    const pdErr = validatePagerDutyRoutingKey(pagerdutyRoutingKey.value);
    if (pdErr) return pdErr;
  }
  const minsTrimmed = String(escalationAfterMinsRaw.value ?? '').trim();
  const escChannels = buildEscalationChannels();
  if (minsTrimmed !== '') {
    const mins = Number(minsTrimmed);
    if (!Number.isInteger(mins) || mins < MIN_ESCALATION_MINS || mins > MAX_ESCALATION_MINS) {
      return `Escalation delay must be an integer between ${MIN_ESCALATION_MINS} and ${MAX_ESCALATION_MINS} minutes.`;
    }
    if (escChannels.length === 0) {
      return 'Select at least one Stage-2 escalation channel when an escalation delay is set.';
    }
  } else if (escChannels.length > 0) {
    return `Enter an escalation delay (${MIN_ESCALATION_MINS} to ${MAX_ESCALATION_MINS} minutes) when Stage-2 escalation channels are selected.`;
  }
  return null;
});

function findExistingObjectChannel(kind: 'slack' | 'discord' | 'email'): NotifyChannelConfig | null {
  const found = props.rule?.notify_channels.find((c) => typeof c === 'object' && c.kind === kind);
  return found ?? null;
}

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
  if (slackEnabled.value) out.push(findExistingObjectChannel(CHANNEL_KIND.SLACK) ?? CHANNEL_KIND.SLACK);
  if (discordEnabled.value) out.push(findExistingObjectChannel(CHANNEL_KIND.DISCORD) ?? CHANNEL_KIND.DISCORD);
  if (emailEnabled.value) out.push(findExistingObjectChannel(CHANNEL_KIND.EMAIL) ?? CHANNEL_KIND.EMAIL);
  if (pagerdutyEnabled.value) {
    const cleanKey = pagerdutyRoutingKey.value.trim();
    out.push(
      cleanKey
        ? { kind: CHANNEL_KIND.PAGERDUTY, routing_key: cleanKey }
        : CHANNEL_KIND.PAGERDUTY,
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
      if (!r) void loadPresets();
    } else {
      window.removeEventListener('keydown', onKeydown);
      presetCtrl?.abort();
      dryRunCtrl?.abort();
      clearChannelSecrets();
    }
  },
  { immediate: true },
);

function clearChannelSecrets(): void {
  webhookSecret.value = '';
  telegramToken.value = '';
  pagerdutyRoutingKey.value = '';
  revealWebhookSecret.value = false;
  revealBotToken.value = false;
  revealPagerDutyKey.value = false;
}

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown);
  presetCtrl?.abort();
  dryRunCtrl?.abort();
  clearChannelSecrets();
});

function buildRulePayload() {
  const silencedIso = silencedUntilLocal.value.trim()
    ? new Date(silencedUntilLocal.value.trim()).toISOString()
    : null;
  const nextScope = { ...(props.rule?.target_scope ?? {}) };
  if (targetNodeId.value) {
    nextScope.node_id = targetNodeId.value;
  } else {
    delete nextScope.node_id;
  }
  const escChannels = buildEscalationChannels();
  const minsTrimmed = String(escalationAfterMinsRaw.value ?? '').trim();
  const escalationAfterMins =
    minsTrimmed !== '' && escChannels.length > 0 ? Number(minsTrimmed) : null;
  return {
    name: name.value.trim(),
    metric_name: metricName.value,
    operator: operator.value,
    threshold: Number(thresholdRaw.value),
    window_secs: Number(windowRaw.value),
    severity: severity.value,
    target_scope: nextScope,
    notify_channels: buildChannels(),
    escalation_after_mins: escalationAfterMins,
    escalation_channels: escalationAfterMins !== null ? escChannels : [],
    resolve_consecutive_cycles: Number(resolveCyclesRaw.value),
    notify_on_resolve: notifyOnResolve.value,
    silenced_until: silencedIso,
    enabled: enabled.value,
  };
}

async function handleDryRun(): Promise<void> {
  if (validationError.value || dryRunning.value) return;
  dryRunCtrl?.abort();
  const ctrl = new AbortController();
  dryRunCtrl = ctrl;
  dryRunning.value = true;
  dryRunError.value = null;
  try {
    const res = await dryRunAlertRule(buildRulePayload(), ctrl.signal);
    if (!ctrl.signal.aborted) {
      dryRunResult.value = res.data;
    }
  } catch (err) {
    if (isAbortError(err)) return;
    dryRunError.value = err instanceof Error ? err.message : 'Dry-run evaluation failed.';
  } finally {
    if (dryRunCtrl === ctrl) dryRunning.value = false;
  }
}

async function submitRule(): Promise<void> {
  if (validationError.value || submitting.value) return;
  submitting.value = true;
  errorMessage.value = null;
  const payload = buildRulePayload();
  try {
    if (props.rule) {
      await updateAlertRule(props.rule.id, payload);
    } else {
      await createAlertRule(payload);
    }
    clearChannelSecrets();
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
          <div v-if="!rule && presets.length > 0" class="presets-box" data-testid="alert-presets-gallery">
            <span class="field-label">1-Click Alert Presets</span>
            <div class="preset-chip-grid">
              <button
                v-for="preset in presets"
                :key="preset.id"
                type="button"
                class="preset-card-btn"
                :data-testid="`alert-preset-${preset.id}`"
                @click="applyPreset(preset)"
              >
                <span class="preset-name">{{ preset.name }}</span>
                <span class="preset-meta font-mono">
                  {{ alertMetricDisplayLabel(preset.metric_name) }} {{ alertOperatorSymbol(preset.operator) }} {{ preset.threshold }}
                </span>
              </button>
            </div>
          </div>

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

            <div class="extra-channels-grid">
              <label class="switch-card">
                <span>Slack</span>
                <input v-model="slackEnabled" type="checkbox" class="ui-switch" data-testid="rule-channel-slack" />
              </label>
              <label class="switch-card">
                <span>Discord</span>
                <input v-model="discordEnabled" type="checkbox" class="ui-switch" data-testid="rule-channel-discord" />
              </label>
              <label class="switch-card">
                <span>Email (SMTP)</span>
                <input v-model="emailEnabled" type="checkbox" class="ui-switch" data-testid="rule-channel-email" />
              </label>
              <label class="switch-card">
                <span>PagerDuty</span>
                <input v-model="pagerdutyEnabled" type="checkbox" class="ui-switch" data-testid="rule-channel-pagerduty" />
              </label>
            </div>
            <div v-if="pagerdutyEnabled" class="sub-fields" data-testid="rule-pagerduty-override-fields">
              <label :for="pdKeyId" class="field-label">PagerDuty Routing Key Override (Optional)</label>
              <div class="input-secret-group">
                <input
                  :id="pdKeyId"
                  v-model="pagerdutyRoutingKey"
                  :type="revealPagerDutyKey ? 'text' : 'password'"
                  class="input font-mono"
                  autocomplete="off"
                  data-testid="rule-pagerduty-key-input"
                  :placeholder="rule ? 'Keep [CONFIGURED] unchanged or enter new key' : 'Leave blank to use workspace PagerDuty key'"
                />
                <button
                  type="button"
                  class="input-secret-btn"
                  data-testid="toggle-rule-pagerduty-key"
                  :aria-pressed="revealPagerDutyKey"
                  :aria-label="revealPagerDutyKey ? 'Hide routing key' : 'Show routing key'"
                  @click="revealPagerDutyKey = !revealPagerDutyKey"
                >
                  <BaseIcon :name="revealPagerDutyKey ? 'eye-off' : 'eye'" :size="14" />
                </button>
              </div>
            </div>
          </div>

          <div class="channels-box" data-testid="rule-escalation-section">
            <div class="esc-head">
              <span class="field-label">Stage-2 Escalation (Optional)</span>
              <button
                v-if="hasAnyEscalationInput"
                type="button"
                class="btn btn-ghost btn-xs"
                data-testid="rule-escalation-clear-btn"
                @click="clearEscalation"
              >
                Clear Escalation
              </button>
            </div>
            <div class="field-group">
              <label :for="escMinsId" class="field-label">Escalate Unacknowledged Incident After</label>
              <div class="input-unit-group">
                <input
                  :id="escMinsId"
                  v-model="escalationAfterMinsRaw"
                  data-testid="rule-escalation-mins-input"
                  type="number"
                  :min="MIN_ESCALATION_MINS"
                  :max="MAX_ESCALATION_MINS"
                  step="1"
                  class="input font-mono text-right"
                  placeholder="Disabled (1-1440)"
                />
                <span class="input-unit-addon">min</span>
              </div>
            </div>
            <div class="esc-channels-grid">
              <label v-for="opt in ESCALATION_CHANNEL_OPTIONS" :key="opt.kind" class="switch-card">
                <span>{{ opt.label }}</span>
                <input
                  type="checkbox"
                  class="ui-switch"
                  :checked="getEscalationToggle(opt.kind)"
                  :data-testid="`rule-escalation-channel-${opt.kind}`"
                  @change="setEscalationToggle(opt.kind, ($event.target as HTMLInputElement).checked)"
                />
              </label>
            </div>
          </div>

          <div class="channels-box" data-testid="rule-auto-resolve-section">
            <span class="field-label">Closed-Loop Auto-Resolve</span>
            <div class="form-grid-2">
              <div class="field-group">
                <label :for="resolveCyclesId" class="field-label">
                  Healthy Cycles Before Auto-Resolve ({{ MIN_RESOLVE_CONSECUTIVE_CYCLES }}–{{ MAX_RESOLVE_CONSECUTIVE_CYCLES }})
                </label>
                <input
                  :id="resolveCyclesId"
                  v-model="resolveCyclesRaw"
                  data-testid="rule-resolve-cycles-input"
                  type="number"
                  :min="MIN_RESOLVE_CONSECUTIVE_CYCLES"
                  :max="MAX_RESOLVE_CONSECUTIVE_CYCLES"
                  step="1"
                  class="input font-mono"
                />
              </div>
              <label class="switch-card resolve-toggle">
                <span>Notify Channels on Auto-Resolve</span>
                <input
                  v-model="notifyOnResolve"
                  type="checkbox"
                  class="ui-switch"
                  data-testid="rule-notify-on-resolve-checkbox"
                />
              </label>
            </div>
          </div>

          <label class="switch-card">
            <span>Rule Enabled</span>
            <input v-model="enabled" type="checkbox" class="ui-switch" />
          </label>

          <p v-if="validationError" class="field-err" role="alert">{{ validationError }}</p>
          <p v-if="dryRunError" class="field-err" role="alert">{{ dryRunError }}</p>

          <div v-if="dryRunResult" class="card dry-run-card" role="status" data-testid="rule-dry-run-result">
            <div class="dry-run-head">
              <strong>Dry-Run Preview</strong>
              <div class="dry-run-badges">
                <span class="badge badge-neutral font-mono">{{ dryRunResult.matched_count }} matched</span>
                <span class="badge font-mono" :class="dryRunResult.would_fire ? 'badge-rose' : 'badge-emerald'">
                  {{ dryRunResult.would_fire ? 'Would Fire' : 'OK' }}
                </span>
              </div>
            </div>
            <div v-if="dryRunResult.matches.length > 0" class="table-scroll-wrapper">
              <table class="operational-table">
                <thead>
                  <tr>
                    <th scope="col">Target</th>
                    <th scope="col" class="text-right">Value</th>
                    <th scope="col">Match Summary</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="(m, idx) in dryRunResult.matches" :key="`${m.target}-${idx}`">
                    <td class="font-mono">{{ m.target }}</td>
                    <td class="text-right font-mono">{{ Number.isFinite(m.value) ? m.value : '--' }}</td>
                    <td>
                      <div class="dry-run-summary">
                        <span class="font-semibold">{{ m.title }}</span>
                        <span v-if="m.summary" class="preset-meta">{{ m.summary }}</span>
                      </div>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>

          <div class="modal-actions">
            <button
              type="button"
              class="btn btn-secondary"
              data-testid="rule-dry-run-btn"
              :disabled="dryRunning || submitting || Boolean(validationError)"
              @click="handleDryRun"
            >
              <span v-if="dryRunning" class="spinner" aria-hidden="true" />
              <span>Dry-Run Preview</span>
            </button>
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
.presets-box { display: flex; flex-direction: column; gap: 8px; padding: 10px 12px; border: 1px solid var(--color-border-subtle); border-radius: var(--rounded-md); background-color: var(--bg-surface); }
.preset-chip-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(170px, 1fr)); gap: 8px; }
.preset-card-btn { text-align: left; padding: 8px 10px; border-radius: var(--rounded-md); border: 1px solid var(--border-interactive); background-color: var(--bg-card); color: var(--text-primary); display: flex; flex-direction: column; gap: 2px; cursor: pointer; }
.preset-card-btn:hover { border-color: var(--border-interactive-hover); background-color: var(--bg-card-hover); }
.preset-card-btn:focus-visible { outline: var(--focus-ring-width) solid var(--focus-ring); outline-offset: 1px; }
.preset-name { font-size: var(--text-caption); font-weight: 600; }
.preset-meta { font-size: 11px; color: var(--text-muted); }
.extra-channels-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; }
.resolve-toggle { align-self: end; }
.esc-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.esc-channels-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(150px, 1fr)); gap: 8px; }
.dry-run-card { padding: 12px; display: flex; flex-direction: column; gap: 8px; }
.dry-run-head, .dry-run-badges { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.dry-run-summary { display: flex; flex-direction: column; gap: 2px; font-size: var(--text-caption); }
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
@media (max-width: 767.98px) {
  .form-grid-2, .form-grid-3, .extra-channels-grid { grid-template-columns: 1fr; }
}
</style>
