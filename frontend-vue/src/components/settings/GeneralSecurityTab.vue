<script setup lang="ts">
import { computed, onUnmounted, reactive, ref, useId, watch } from 'vue';
import { validateX25519KeyInput } from '@/api/backups';
import {
  GOVERNANCE_MODE,
  normalizeGovernanceMode,
  type GovernanceMode,
} from '@/api/governance';
import { CAPABILITY } from '@/api/iam';
import {
  TIER3_SETTINGS_SPECS,
  parseTier3Integer,
  updateWorkspaceSettings,
  validateTier3FieldValue,
  verifyTotp,
  type Tier3FieldSpec,
  type Tier3NumericKey,
  type UpdateWorkspaceSettingsRequest,
  type WorkspaceSettingsDto,
} from '@/api/settings';
import { useAuthStore } from '@/stores/authStore';
import { useAppStore } from '@/stores/appStore';
import { isAbortError } from '@/utils/format';
import StatusDot from '@/components/common/StatusDot.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import ActiveSessionsPanel from '@/components/settings/ActiveSessionsPanel.vue';
import VaultSecretsPanel from '@/components/settings/VaultSecretsPanel.vue';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const props = defineProps<{
  isAdmin: boolean;
  settings: WorkspaceSettingsDto | null;
}>();

const emit = defineEmits<{
  updated: [settings: WorkspaceSettingsDto];
  'open-enroll': [];
}>();

const auth = useAuthStore();
const app = useAppStore();
const canManageVault = computed(
  () => props.isAdmin && auth.isAuthenticated && auth.isAdmin && auth.can(CAPABILITY.SETTINGS_MANAGE),
);
const uid = useId();
const wsNameId = `set-wsname-${uid}`;
const pubKeyId = `set-pubkey-${uid}`;
const pubKeyErrId = `set-pubkey-err-${uid}`;
const sloTargetId = `set-slotgt-${uid}`;
const sloWindowId = `set-slowin-${uid}`;
const sloTargetErrId = `set-slotgt-err-${uid}`;
const sloWindowErrId = `set-slowin-err-${uid}`;
const requireMfaId = `set-reqmfa-${uid}`;
const govModeName = `set-govmode-${uid}`;
const disPwId = `set-dispw-${uid}`;
const disCodeId = `set-discode-${uid}`;

const tier3Ids = Object.fromEntries(
  TIER3_SETTINGS_SPECS.map((spec) => [
    spec.key,
    { inputId: `set-${spec.key}-${uid}`, errId: `set-${spec.key}-err-${uid}` },
  ]),
) as Record<Tier3NumericKey, { inputId: string; errId: string }>;

const tier3Fieldsets: readonly {
  id: string;
  accent: 'amber' | 'teal';
  legend: string;
  icon: string;
  description: string;
  specs: readonly Tier3FieldSpec[];
}[] = [
  {
    id: 'security',
    accent: 'amber',
    legend: 'Security & Session TTLs',
    icon: 'key-round',
    description: 'Authentication challenge lifetimes, session tickets, and audit retention.',
    specs: TIER3_SETTINGS_SPECS.filter((s) => s.category === 'security'),
  },
  {
    id: 'operations',
    accent: 'teal',
    legend: 'Operations & Terminal Policies',
    icon: 'terminal',
    description: 'Playbook cooldowns, approval windows, and terminal timeout limits.',
    specs: TIER3_SETTINGS_SPECS.filter((s) => s.category === 'operations'),
  },
];

const wsName = ref('');
const x25519PublicKey = ref('');
const sloTargetPct = ref('99.9');
const sloWindowDays = ref('30');
const requireMfa = ref(false);
const governanceMode = ref<GovernanceMode>(GOVERNANCE_MODE.TEAM_FOUR_EYES);
const requireFourEyes = computed<boolean>(
  () => governanceMode.value === GOVERNANCE_MODE.TEAM_FOUR_EYES,
);
const approvalRequestId = ref('');

const tier3Values = reactive<Record<Tier3NumericKey, string>>(
  Object.fromEntries(
    TIER3_SETTINGS_SPECS.map((s) => [s.key, String(s.defaultValue)]),
  ) as Record<Tier3NumericKey, string>,
);

const savingWs = ref(false);
const wsError = ref<string | null>(null);
const wsNotice = ref<string | null>(null);
const copiedWsId = ref(false);

const disableOpen = ref(false);
const disablePassword = ref('');
const disableCode = ref('');
const disablingTotp = ref(false);
const totpError = ref<string | null>(null);
const totpNotice = ref<string | null>(null);
let copyTimer: ReturnType<typeof setTimeout> | null = null;
let saveController: AbortController | null = null;
let awaitingStepUp = false;

watch(
  () => props.settings,
  (s) => {
    if (!s) return;
    wsName.value = s.name;
    x25519PublicKey.value = s.x25519_public_key ?? '';
    sloTargetPct.value = String(s.slo_target_pct ?? 99.9);
    sloWindowDays.value = String(s.slo_window_days ?? 30);
    requireMfa.value = Boolean(s.require_mfa);
    governanceMode.value = normalizeGovernanceMode(s.governance_mode);
    if (!s.require_four_eyes && governanceMode.value !== GOVERNANCE_MODE.SOLO_DEVOPS) {
      approvalRequestId.value = '';
    }
    for (const spec of TIER3_SETTINGS_SPECS) {
      tier3Values[spec.key] = String(s[spec.key] ?? spec.defaultValue);
    }
  },
  { immediate: true },
);

const keyError = computed(() => {
  const trimmed = x25519PublicKey.value.trim();
  return trimmed ? validateX25519KeyInput(trimmed, 'X25519 public key') : null;
});

const parsedSloTarget = computed<number | null>(() => {
  const raw = String(sloTargetPct.value).trim();
  if (!raw) return null;
  const n = Number(raw);
  return Number.isFinite(n) ? n : Number.NaN;
});

const sloTargetError = computed(() => {
  const val = parsedSloTarget.value;
  if (val === null) return 'SLO target is required (> 0 to 100%).';
  if (!Number.isFinite(val) || val <= 0 || val > 100) {
    return 'SLO target must be greater than 0 and at most 100%.';
  }
  return null;
});

const parsedSloWindow = computed<number | null>(() => {
  const raw = String(sloWindowDays.value).trim();
  if (!raw) return null;
  const n = Number(raw);
  return Number.isFinite(n) ? n : Number.NaN;
});

const sloWindowError = computed(() => {
  const val = parsedSloWindow.value;
  if (val === null) return 'SLO window is required (1–365 days).';
  if (!Number.isInteger(val) || val < 1 || val > 365) {
    return 'SLO window must be an integer between 1 and 365 days.';
  }
  return null;
});

const tier3Errors = computed<Record<Tier3NumericKey, string | null>>(() => {
  const errs = {} as Record<Tier3NumericKey, string | null>;
  for (const spec of TIER3_SETTINGS_SPECS) {
    errs[spec.key] = validateTier3FieldValue(spec, tier3Values[spec.key]);
  }
  const idleVal = parseTier3Integer(tier3Values.terminal_idle_timeout_secs);
  const maxVal = parseTier3Integer(tier3Values.terminal_max_duration_secs);
  if (
    !errs.terminal_idle_timeout_secs &&
    !errs.terminal_max_duration_secs &&
    idleVal !== null &&
    maxVal !== null &&
    maxVal < idleVal
  ) {
    errs.terminal_max_duration_secs =
      'Terminal max duration must be greater than or equal to terminal idle timeout.';
  }
  return errs;
});

const activeAdminCount = computed(() =>
  typeof props.settings?.active_admin_count === 'number'
    ? props.settings.active_admin_count
    : auth.activeAdminCount,
);

const isGovernanceDowngrade = computed(() => {
  if (!props.settings) return false;
  return (
    normalizeGovernanceMode(props.settings.governance_mode) === GOVERNANCE_MODE.TEAM_FOUR_EYES &&
    governanceMode.value === GOVERNANCE_MODE.SOLO_DEVOPS
  );
});

const isFourEyesFlagDowngrade = computed(
  () => Boolean(props.settings?.require_four_eyes) && !requireFourEyes.value,
);

const relaxedTier3Map = computed<Record<string, number>>(() => {
  const s = props.settings;
  if (!s) return {};
  const map: Record<string, number> = {};
  for (const spec of TIER3_SETTINGS_SPECS) {
    if (spec.downgradeOn === 'none') continue;
    const next = parseTier3Integer(tier3Values[spec.key]);
    if (next === null || !Number.isInteger(next)) continue;
    const prev = s[spec.key] ?? spec.defaultValue;
    if ((spec.downgradeOn === 'increase' && next > prev) || (spec.downgradeOn === 'decrease' && next < prev)) {
      map[spec.key] = next;
    }
  }
  return map;
});

const isOtherSecurityDowngrade = computed(() => {
  const s = props.settings;
  if (!s) return false;
  return (Boolean(s.require_mfa) && !requireMfa.value) || Object.keys(relaxedTier3Map.value).length > 0;
});

const isSecurityDowngrade = computed(
  () => isGovernanceDowngrade.value || isFourEyesFlagDowngrade.value || isOtherSecurityDowngrade.value,
);

const isSingleAdminUnblock = computed(
  () =>
    activeAdminCount.value <= 1 &&
    (isGovernanceDowngrade.value || isFourEyesFlagDowngrade.value) &&
    !isOtherSecurityDowngrade.value,
);

const requiresPeerForGovernanceDowngrade = computed(
  () => isGovernanceDowngrade.value && activeAdminCount.value >= 2,
);

const showFourEyesPanel = computed(
  () => Boolean(props.settings?.require_four_eyes) || requiresPeerForGovernanceDowngrade.value,
);

const approvalReqError = computed(() => {
  if (!showFourEyesPanel.value) return null;
  const trimmed = approvalRequestId.value.trim();
  if (!trimmed) {
    return requiresPeerForGovernanceDowngrade.value
      ? 'Peer 4-Eyes approval UUID is required to downgrade governance mode with 2+ active Admins.'
      : null;
  }
  return UUID_REGEX.test(trimmed) ? null : '4-Eyes approval request ID must be a valid UUID.';
});

const hasValidationErrors = computed(
  () =>
    Boolean(keyError.value) ||
    Boolean(sloTargetError.value) ||
    Boolean(sloWindowError.value) ||
    Boolean(approvalReqError.value) ||
    TIER3_SETTINGS_SPECS.some((spec) => Boolean(tier3Errors.value[spec.key])),
);

const securityDowngradePayload = computed<Record<string, unknown> | null>(() => {
  const s = props.settings;
  if (!s) return null;
  const ttlMap = relaxedTier3Map.value;
  const hasTtlOrGov = Object.keys(ttlMap).length > 0 || isGovernanceDowngrade.value;
  const out: Record<string, unknown> = { ...ttlMap };
  if (isGovernanceDowngrade.value) out.governance_mode = GOVERNANCE_MODE.SOLO_DEVOPS;
  if (requireFourEyes.value !== Boolean(s.require_four_eyes) || !hasTtlOrGov) out.require_four_eyes = requireFourEyes.value;
  if (requireMfa.value !== Boolean(s.require_mfa) || !hasTtlOrGov) out.require_mfa = requireMfa.value;
  return out;
});

async function copyWorkspaceId(): Promise<void> {
  const id = props.settings?.workspace_id ?? auth.workspaceId;
  try {
    await navigator.clipboard.writeText(id);
    copiedWsId.value = true;
    if (copyTimer) clearTimeout(copyTimer);
    copyTimer = setTimeout(() => {
      copiedWsId.value = false;
    }, 2000);
  } catch (err) {
    wsError.value = err instanceof Error ? err.message : 'Clipboard copy unavailable.';
  }
}

async function saveGeneralSettings(): Promise<void> {
  if (
    !props.isAdmin ||
    !props.settings ||
    hasValidationErrors.value ||
    !wsName.value.trim() ||
    savingWs.value
  ) {
    return;
  }
  savingWs.value = true;
  wsError.value = null;
  wsNotice.value = null;
  try {
    const payload: UpdateWorkspaceSettingsRequest = {
      name: wsName.value.trim(),
      x25519_public_key: x25519PublicKey.value.trim() || null,
    };
    if (parsedSloTarget.value !== null && !sloTargetError.value) {
      payload.slo_target_pct = parsedSloTarget.value;
    }
    if (parsedSloWindow.value !== null && !sloWindowError.value) {
      payload.slo_window_days = parsedSloWindow.value;
    }
    const wasMfa = Boolean(props.settings.require_mfa);
    const wasFourEyes = Boolean(props.settings.require_four_eyes);
    if (props.settings.require_mfa !== undefined || requireMfa.value !== wasMfa) {
      payload.require_mfa = requireMfa.value;
    }
    if (props.settings.require_four_eyes !== undefined || requireFourEyes.value !== wasFourEyes) {
      payload.require_four_eyes = requireFourEyes.value;
    }
    const prevGovMode = normalizeGovernanceMode(props.settings.governance_mode);
    if (props.settings.governance_mode !== undefined || governanceMode.value !== prevGovMode) {
      payload.governance_mode = governanceMode.value;
    }
    for (const spec of TIER3_SETTINGS_SPECS) {
      const next = parseTier3Integer(tier3Values[spec.key]);
      const prev = props.settings[spec.key] ?? spec.defaultValue;
      if (
        next !== null &&
        !tier3Errors.value[spec.key] &&
        (props.settings[spec.key] !== undefined || next !== prev)
      ) {
        payload[spec.key] = next;
      }
    }

    let stepUpToken: string | undefined;
    awaitingStepUp = true;
    try {
      if (isSecurityDowngrade.value) {
        const wsId = props.settings.workspace_id ?? auth.workspaceId;
        const token = await app.requestStepUp({
          actionSummary: 'Downgrade Workspace Security Policy',
          resourceId: wsId,
          action: 'settings.security_downgrade',
          targetId: wsId,
          allowSoloTransition: isSingleAdminUnblock.value,
        });
        if (!token) return;
        stepUpToken = token;
      }

      saveController?.abort();
      saveController = new AbortController();
      const approvalId =
        showFourEyesPanel.value && approvalRequestId.value.trim()
          ? approvalRequestId.value.trim()
          : undefined;
      const res = await updateWorkspaceSettings(
        payload,
        stepUpToken,
        approvalId,
        saveController.signal,
      );
      approvalRequestId.value = '';
      auth.syncWorkspaceGovernance(res.data.workspace_id, {
        name: res.data.name,
        governance_mode: res.data.governance_mode,
        active_admin_count: res.data.active_admin_count,
        require_mfa: res.data.require_mfa,
      });
      if (res.data.governance_mode !== undefined && res.data.governance_mode !== prevGovMode) {
        void auth.refreshMe();
      }
      emit('updated', res.data);
      wsNotice.value = 'Workspace defaults updated.';
    } finally {
      awaitingStepUp = false;
    }
  } catch (err) {
    if (isAbortError(err)) return;
    wsError.value = err instanceof Error ? err.message : 'Failed to save workspace settings.';
  } finally {
    savingWs.value = false;
  }
}

async function submitDisableTotp(): Promise<void> {
  const cleanCode = disableCode.value.replace(/\D/g, '').slice(0, 6);
  if (!disablePassword.value || cleanCode.length !== 6 || disablingTotp.value) return;
  disablingTotp.value = true;
  totpError.value = null;
  totpNotice.value = null;
  try {
    const res = await verifyTotp({ code: cleanCode, disable: true, password: disablePassword.value });
    if (!res.data.totp_enabled && auth.user) {
      auth.setUser({ ...auth.user, totp_enabled: false });
    }
    disableOpen.value = false;
    disablePassword.value = '';
    disableCode.value = '';
    totpNotice.value = 'Two-factor authentication has been disabled.';
  } catch (err) {
    totpError.value = err instanceof Error ? err.message : 'Failed to disable 2FA.';
  } finally {
    disablingTotp.value = false;
  }
}

onUnmounted(() => {
  if (copyTimer) clearTimeout(copyTimer);
  saveController?.abort();
  saveController = null;
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
  disablePassword.value = '';
  disableCode.value = '';
});
</script>

<template>
  <div class="gen-stack config-container">
    <form v-if="isAdmin && settings" class="setting-form" @submit.prevent="saveGeneralSettings">
      <div v-if="wsNotice" class="notice-banner" role="status">{{ wsNotice }}</div>
      <div v-if="wsError" class="alert-banner" role="alert">{{ wsError }}</div>

      <section class="split-section">
        <div class="split-rail">
          <div class="split-title-row">
            <span class="settings-card-icon" data-accent="sky" aria-hidden="true"><BaseIcon name="shield" :size="15" /></span>
            <h2 class="split-title">Workspace Identity &amp; X25519 Key</h2>
          </div>
          <p class="split-desc">Workspace identifier, metric retention defaults, and backup encryption key.</p>
        </div>

        <div class="split-panel">
          <div class="setting-section">
            <div class="setting-row-h is-wide">
              <div class="setting-row-info">
                <span class="setting-row-label">Workspace ID</span>
              </div>
              <div class="setting-row-control is-wide">
                <div class="copy-row">
                  <code class="input font-mono readonly-box">{{ settings.workspace_id }}</code>
                  <button type="button" class="btn btn-secondary" @click="copyWorkspaceId">
                    <BaseIcon :name="copiedWsId ? 'check' : 'copy'" :size="14" />
                    <span>{{ copiedWsId ? 'Copied' : 'Copy' }}</span>
                  </button>
                </div>
              </div>
            </div>

            <div class="setting-row-h is-wide">
              <div class="setting-row-info">
                <label :for="wsNameId" class="setting-row-label">Workspace Name</label>
              </div>
              <div class="setting-row-control is-wide">
                <input :id="wsNameId" v-model="wsName" :name="wsNameId" type="text" class="input" maxlength="120" required />
              </div>
            </div>

            <div class="setting-row-h is-wide">
              <div class="setting-row-info">
                <span class="setting-row-label">Partition Retention</span>
              </div>
              <div class="setting-row-control is-wide">
                <div class="retention-pills font-mono">
                  <span class="badge badge-sky">Raw Telemetry: {{ settings.retention.raw_metrics_days }}d</span>
                  <span class="badge badge-teal">1m Rollups: {{ settings.retention.metrics_1m_days }}d</span>
                  <span class="badge badge-emerald">Audit Ledger: {{ settings.retention.audit_events_days }}d</span>
                </div>
              </div>
            </div>

            <div class="setting-row-h is-wide">
              <div class="setting-row-info">
                <label :for="pubKeyId" class="setting-row-label">Workspace X25519 Backup Public Key</label>
                <span v-if="keyError" :id="pubKeyErrId" class="field-err" role="alert">{{ keyError }}</span>
              </div>
              <div class="setting-row-control is-wide">
                <input
                  :id="pubKeyId"
                  v-model="x25519PublicKey"
                  :name="pubKeyId"
                  type="text"
                  class="input font-mono"
                  autocomplete="off"
                  placeholder="32-byte hex or base64 public key"
                  :aria-invalid="Boolean(keyError)"
                  :aria-describedby="keyError ? pubKeyErrId : undefined"
                />
              </div>
            </div>
          </div>
        </div>
      </section>

      <section class="split-section">
        <div class="split-rail">
          <div class="split-title-row">
            <span class="settings-card-icon" data-accent="emerald" aria-hidden="true"><BaseIcon name="activity" :size="15" /></span>
            <h2 class="split-title">SLO &amp; Governance Controls</h2>
          </div>
          <p class="split-desc">Availability objective targets and dual-admin security guardrails.</p>
        </div>

        <div class="split-panel">
          <fieldset class="setting-fieldset">
            <legend class="sr-only">SLO &amp; Governance Controls</legend>

            <div class="slo-grid">
              <div class="setting-row-h">
                <div class="setting-row-info">
                  <label :for="sloTargetId" class="setting-row-label">SLO Availability Target</label>
                  <span class="setting-range font-mono">0.001–100%</span>
                  <span v-if="sloTargetError" :id="sloTargetErrId" class="field-err" role="alert">{{ sloTargetError }}</span>
                </div>
                <div class="setting-row-control">
                  <div class="input-unit-group is-compact">
                    <input
                      :id="sloTargetId"
                      v-model="sloTargetPct"
                      :name="sloTargetId"
                      type="number"
                      step="any"
                      min="0.001"
                      max="100"
                      required
                      class="input font-mono text-right tier3-num-input"
                      data-testid="slo-target-input"
                      :aria-invalid="Boolean(sloTargetError)"
                      :aria-describedby="sloTargetError ? sloTargetErrId : undefined"
                    />
                    <span class="input-unit-addon">%</span>
                  </div>
                </div>
              </div>

              <div class="setting-row-h">
                <div class="setting-row-info">
                  <label :for="sloWindowId" class="setting-row-label">SLO Rolling Window</label>
                  <span class="setting-range font-mono">1–365d</span>
                  <span v-if="sloWindowError" :id="sloWindowErrId" class="field-err" role="alert">{{ sloWindowError }}</span>
                </div>
                <div class="setting-row-control">
                  <div class="input-unit-group is-compact">
                    <input
                      :id="sloWindowId"
                      v-model="sloWindowDays"
                      :name="sloWindowId"
                      type="number"
                      step="1"
                      min="1"
                      max="365"
                      required
                      class="input font-mono text-right tier3-num-input"
                      data-testid="slo-window-input"
                      :aria-invalid="Boolean(sloWindowError)"
                      :aria-describedby="sloWindowError ? sloWindowErrId : undefined"
                    />
                    <span class="input-unit-addon">d</span>
                  </div>
                </div>
              </div>
            </div>

            <div class="gov-mode-block" role="radiogroup" aria-label="Workspace Governance Mode">
              <div class="gov-mode-head">
                <span class="setting-row-label">Governance Mode</span>
                <span class="badge badge-neutral font-mono" data-testid="governance-admin-count">
                  {{ activeAdminCount }} active Admin{{ activeAdminCount === 1 ? '' : 's' }}
                </span>
              </div>
              <div class="gov-mode-grid">
                <label class="gov-mode-opt" :class="{ 'is-selected': governanceMode === GOVERNANCE_MODE.SOLO_DEVOPS }">
                  <input
                    v-model="governanceMode"
                    :name="govModeName"
                    type="radio"
                    :value="GOVERNANCE_MODE.SOLO_DEVOPS"
                    data-testid="governance-mode-solo_devops"
                  />
                  <span class="gov-mode-copy">
                    <strong>Solo DevOps (Single-Admin)</strong>
                    <span class="setting-range">Direct Admin execution for Host PTY, Files, Scripts &amp; remediations (hash-chain audited).</span>
                  </span>
                </label>
                <label class="gov-mode-opt" :class="{ 'is-selected': governanceMode === GOVERNANCE_MODE.TEAM_FOUR_EYES }">
                  <input
                    v-model="governanceMode"
                    :name="govModeName"
                    type="radio"
                    :value="GOVERNANCE_MODE.TEAM_FOUR_EYES"
                    data-testid="governance-mode-team_four_eyes"
                  />
                  <span class="gov-mode-copy">
                    <strong>Team 4-Eyes (Dual-Admin Required)</strong>
                    <span class="setting-range">Independent 2nd Admin peer approval + Step-Up TOTP on every destructive action.</span>
                  </span>
                </label>
              </div>
              <p v-if="requiresPeerForGovernanceDowngrade" class="field-err" role="status">
                {{ activeAdminCount }} active Admins — switching to Solo DevOps requires peer 4-Eyes approval below.
              </p>
              <p v-else-if="isSingleAdminUnblock && isGovernanceDowngrade" class="setting-range" role="status">
                Single-Admin workspace — direct switch to Solo DevOps permitted without a peer ticket.
              </p>
            </div>

            <div class="guard-checks">
              <div class="switch-card">
                <label :for="requireMfaId" class="switch-card-label">Require Workspace MFA (TOTP)</label>
                <input
                  :id="requireMfaId"
                  v-model="requireMfa"
                  :name="requireMfaId"
                  type="checkbox"
                  class="ui-switch"
                  data-testid="require-mfa-checkbox"
                />
              </div>
            </div>

            <div v-if="showFourEyesPanel" class="fe-panel-row">
              <FourEyesApprovalBar
                v-model="approvalRequestId"
                action-kind="settings.security_downgrade"
                :target-id="settings.workspace_id"
                :target-label="settings.name"
                :payload="securityDowngradePayload"
                :mandatory="isSecurityDowngrade && !isSingleAdminUnblock"
                :allow-solo-bypass="!requiresPeerForGovernanceDowngrade"
                :reason="`Workspace security policy update for ${settings.name}`"
                input-test-id="approval-request-id-input"
                queue-btn-test-id="settings-queue-approval-btn"
                toggle-helper-test-id="settings-toggle-helper"
                :disabled="savingWs"
              />
            </div>
          </fieldset>
        </div>
      </section>

      <section v-for="group in tier3Fieldsets" :key="group.id" class="split-section">
        <div class="split-rail">
          <div class="split-title-row">
            <span class="settings-card-icon" :data-accent="group.accent" aria-hidden="true"><BaseIcon :name="group.icon" :size="15" /></span>
            <h2 class="split-title">{{ group.legend }}</h2>
          </div>
          <p class="split-desc">{{ group.description }}</p>
        </div>

        <div class="split-panel">
          <fieldset class="setting-fieldset">
            <legend class="sr-only">{{ group.legend }}</legend>
            <div class="policy-rows">
              <div v-for="spec in group.specs" :key="spec.key" class="setting-row-h" :title="spec.hint">
                <div class="setting-row-info">
                  <label :for="tier3Ids[spec.key].inputId" class="setting-row-label">{{ spec.label }}</label>
                  <span class="setting-range font-mono">{{ spec.min }}–{{ spec.max }}{{ spec.unit === 'secs' ? 's' : 'd' }}</span>
                  <span
                    v-if="tier3Errors[spec.key]"
                    :id="tier3Ids[spec.key].errId"
                    class="field-err"
                    role="alert"
                  >
                    {{ tier3Errors[spec.key] }}
                  </span>
                </div>
                <div class="setting-row-control">
                  <div class="input-unit-group is-compact">
                    <input
                      :id="tier3Ids[spec.key].inputId"
                      v-model="tier3Values[spec.key]"
                      :name="tier3Ids[spec.key].inputId"
                      type="number"
                      step="1"
                      :min="spec.min"
                      :max="spec.max"
                      required
                      class="input font-mono text-right tier3-num-input"
                      :data-testid="`setting-${spec.key}`"
                      :aria-invalid="Boolean(tier3Errors[spec.key])"
                      :aria-describedby="tier3Errors[spec.key] ? tier3Ids[spec.key].errId : undefined"
                    />
                    <span class="input-unit-addon">{{ spec.unit === 'secs' ? 's' : 'd' }}</span>
                  </div>
                </div>
              </div>
            </div>
          </fieldset>
        </div>
      </section>

      <div class="split-actions-row">
        <div class="split-actions-body">
          <div v-if="isSecurityDowngrade" class="downgrade-hint" role="status">
            Security relaxation detected — Step-Up TOTP verification{{
              settings.require_four_eyes ? ' (and 4-Eyes approval when required by workspace policy)' : ''
            }} will be prompted on save.
          </div>

          <div class="form-actions">
            <button
              type="submit"
              class="btn btn-primary"
              :disabled="savingWs || !wsName.trim() || hasValidationErrors"
            >
              <span v-if="savingWs" class="spinner" aria-hidden="true" />
              <span>Save Defaults</span>
            </button>
          </div>
        </div>
      </div>
    </form>

    <section class="split-section">
      <div class="split-rail">
        <div class="split-title-row">
          <span class="settings-card-icon" data-accent="sky" aria-hidden="true"><BaseIcon name="lock" :size="15" /></span>
          <h2 class="split-title">Personal Two-Factor Authentication (TOTP)</h2>
        </div>
        <p class="split-desc">Authenticator protection for account sign-in and Step-Up verification.</p>
      </div>

      <div class="split-panel">
        <div class="totp-status-row">
          <span class="setting-row-label">Authenticator Status</span>
          <StatusDot
            :status="auth.user?.totp_enabled ? 'enabled' : 'pending'"
            :label="auth.user?.totp_enabled ? 'Enabled' : 'Not Enrolled'"
          />
        </div>

        <div v-if="totpNotice || totpError" class="totp-panel-banners">
          <div v-if="totpNotice" class="notice-banner" role="status">{{ totpNotice }}</div>
          <div v-if="totpError" class="alert-banner" role="alert">{{ totpError }}</div>
        </div>

        <div class="totp-panel-body">
          <div v-if="!auth.user?.totp_enabled" class="form-actions">
            <button type="button" class="btn btn-primary" data-testid="enroll-totp-btn" @click="emit('open-enroll')">
              Enroll 2FA
            </button>
          </div>

          <div v-else class="disable-wrap">
            <button v-if="!disableOpen" type="button" class="btn btn-danger" @click="disableOpen = true">
              Disable 2FA
            </button>
            <form v-else class="totp-disable-form" @submit.prevent="submitDisableTotp">
              <div class="totp-disable-grid">
                <div class="setting-row">
                  <label :for="disPwId" class="field-label">Current Password</label>
                  <input :id="disPwId" v-model="disablePassword" :name="disPwId" type="password" class="input" autocomplete="current-password" required />
                </div>
                <div class="setting-row">
                  <label :for="disCodeId" class="field-label">Current 6-Digit Authenticator Code</label>
                  <input :id="disCodeId" v-model="disableCode" :name="disCodeId" type="text" inputmode="numeric" maxlength="6" class="input font-mono" required />
                </div>
              </div>
              <div class="form-actions">
                <button type="button" class="btn btn-secondary" @click="disableOpen = false">Cancel</button>
                <button type="submit" class="btn btn-danger" :disabled="disablingTotp">
                  Confirm Disable 2FA
                </button>
              </div>
            </form>
          </div>
        </div>
      </div>
    </section>

    <ActiveSessionsPanel />
    <VaultSecretsPanel v-if="canManageVault" />
  </div>
</template>

<style scoped>
.gen-stack { display: flex; flex-direction: column; gap: 0; width: 100%; min-width: 0; }
.setting-form { display: flex; flex-direction: column; gap: 0; min-width: 0; }
.setting-form > .notice-banner, .setting-form > .alert-banner { margin-bottom: 16px; }
.split-section { display: grid; grid-template-columns: 260px minmax(0, 1fr); gap: 24px 36px; align-items: start; padding: 24px 0; border-bottom: 1px solid var(--color-border-subtle); min-width: 0; }
.split-section-last { border-bottom: 0; }
.split-rail { display: flex; flex-direction: column; gap: 8px; min-width: 0; }
.split-title-row { display: flex; align-items: center; gap: 8px; min-width: 0; }
.settings-card-icon { display: inline-flex; align-items: center; justify-content: center; width: 28px; height: 28px; flex-shrink: 0; border-radius: var(--rounded-sm); background-color: var(--bg-tonal-subtle); border: 1px solid var(--color-border-subtle); color: var(--text-secondary); }
.settings-card-icon[data-accent="sky"] { background-color: var(--bg-pill-sky); border-color: var(--border-pill-sky); color: var(--fg-pill-sky); }
.settings-card-icon[data-accent="emerald"] { background-color: var(--bg-pill-emerald); border-color: var(--border-pill-emerald); color: var(--fg-pill-emerald); }
.settings-card-icon[data-accent="amber"] { background-color: var(--bg-pill-amber); border-color: var(--border-pill-amber); color: var(--fg-pill-amber); }
.settings-card-icon[data-accent="teal"] { background-color: var(--bg-pill-teal); border-color: var(--border-pill-teal); color: var(--fg-pill-teal); }
.split-panel :deep(.input-unit-addon) { background-color: var(--bg-tonal-subtle); color: var(--color-primary); font-weight: 600; }
.split-title { font-size: var(--text-title-sm); font-weight: 600; line-height: 1.3; color: var(--text-primary); }
.split-desc { font-size: var(--text-body-sm); line-height: 1.45; color: var(--text-secondary); }
.split-panel { background-color: var(--surface-1); border: 1px solid var(--color-border-subtle); border-radius: var(--rounded-lg); box-shadow: var(--shadow-card-specular); overflow: hidden; min-width: 0; }
.split-panel > .setting-section:last-child, .split-panel > .setting-fieldset:last-child { margin-bottom: -1px; }
.setting-section { display: flex; flex-direction: column; min-width: 0; }
.setting-fieldset { min-width: 0; width: 100%; margin: 0; padding: 0; border: 0; display: flex; flex-direction: column; gap: 0; }
.slo-grid, .policy-rows { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 0; min-width: 0; }
.guard-checks { display: grid; grid-template-columns: minmax(0, 1fr); gap: 0; min-width: 0; }
.setting-row { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.setting-row-h { display: grid; grid-template-columns: minmax(0, 1fr) 128px; align-items: center; gap: 12px; padding: 12px 16px; background-color: transparent; border: 0; border-bottom: 1px solid var(--color-border-row); border-radius: 0; min-width: 0; }
.setting-row-h.is-wide { grid-template-columns: minmax(0, 1fr) clamp(220px, 50%, 440px); gap: 16px; padding: 12px 16px; background-color: transparent; border: 0; border-bottom: 1px solid var(--color-border-row); border-radius: 0; }
.switch-card-label { font-size: var(--text-body-sm); font-weight: 500; color: var(--text-primary); cursor: pointer; }
.split-panel .switch-card { min-height: 48px; padding: 12px 16px; background-color: transparent; border: 0; border-bottom: 1px solid var(--color-border-row); border-radius: 0; box-shadow: none; }
.split-panel .switch-card:hover:not(:has(.ui-switch:disabled)) { background-color: var(--bg-tonal-subtle); border-color: var(--color-border-row); }
@media (min-width: 768px) {
  .slo-grid > .setting-row-h:nth-child(odd), .policy-rows > .setting-row-h:nth-child(odd) { border-right: 1px solid var(--color-border-row); }
}
.setting-row-info { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.gov-mode-block { display: flex; flex-direction: column; gap: 8px; padding: 12px 16px; border-bottom: 1px solid var(--color-border-row); }
.gov-mode-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.gov-mode-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; }
.gov-mode-opt { display: flex; align-items: flex-start; gap: 8px; padding: 10px 12px; border-radius: var(--rounded-md); border: 1px solid var(--color-border-subtle); background-color: var(--bg-field); cursor: pointer; font-size: var(--text-body-sm); color: var(--text-primary); }
.gov-mode-opt.is-selected { border-color: var(--focus-ring); background-color: var(--color-primary-subtle); }
.gov-mode-opt:has(input:focus-visible) { outline: var(--focus-ring-width) solid var(--focus-ring); outline-offset: 1px; }
.gov-mode-copy { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.fe-panel-row { padding: 12px 16px; border-bottom: 1px solid var(--color-border-row); }
.setting-row-label { font-size: var(--text-body-sm); font-weight: 500; color: var(--text-primary); }
.setting-range { font-size: 11px; color: var(--text-muted); line-height: 1.3; }
.setting-row-control { display: flex; justify-content: flex-end; min-width: 0; }
.setting-row-control.is-wide { display: block; width: 100%; }
.tier3-num-input { width: 100%; min-width: 0; text-align: right; }
.copy-row { display: flex; align-items: center; gap: 8px; min-width: 0; }
.readonly-box { flex: 1; display: flex; align-items: center; white-space: nowrap; overflow-x: auto; overflow-y: hidden; min-width: 0; }
.retention-pills { display: flex; gap: 8px; flex-wrap: wrap; justify-content: flex-end; }
.field-err { font-size: var(--text-caption); color: var(--color-status-offline); margin-top: 4px; }
.split-actions-row { display: grid; grid-template-columns: 260px minmax(0, 1fr); gap: 24px 36px; padding: 20px 0 24px; border-bottom: 1px solid var(--color-border-subtle); min-width: 0; }
.split-actions-body { grid-column: 2; display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.form-actions { display: flex; justify-content: flex-start; gap: 8px; flex-wrap: wrap; }
.notice-banner { padding: 12px 16px; border-radius: var(--rounded-lg); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); box-shadow: var(--shadow-card-specular); font-size: var(--text-caption); }
.downgrade-hint { padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); font-size: var(--text-caption); }
.totp-status-row { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; padding: 12px 16px; border-bottom: 1px solid var(--color-border-row); }
.totp-panel-banners { display: flex; flex-direction: column; gap: 8px; padding: 12px 16px 0; }
.totp-panel-body { padding: 16px; display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.totp-disable-form { display: flex; flex-direction: column; gap: 16px; min-width: 0; }
.totp-disable-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; min-width: 0; }
.disable-wrap { display: flex; flex-direction: column; align-items: flex-start; gap: 12px; min-width: 0; }
.disable-wrap > .totp-disable-form { width: 100%; }
@media (max-width: 1023.98px) {
  .split-section, .split-actions-row { grid-template-columns: minmax(0, 1fr); gap: 12px; padding: 20px 0; }
  .split-actions-body { grid-column: 1; }
  .setting-row-h, .setting-row-h.is-wide { grid-template-columns: minmax(0, 1fr); gap: 8px; align-items: stretch; }
  .setting-row-h:not(.is-wide) .setting-row-control { justify-content: flex-start; width: 100%; }
  .retention-pills { justify-content: flex-start; }
  .guard-checks { grid-template-columns: minmax(0, 1fr); }
}
@media (max-width: 767.98px) {
  .slo-grid, .policy-rows, .totp-disable-grid, .gov-mode-grid { grid-template-columns: 1fr; }
  .copy-row { flex-wrap: wrap; align-items: stretch; }
  .readonly-box {
    white-space: normal;
    overflow-wrap: anywhere;
    overflow-x: visible;
    height: auto;
    min-height: 36px;
    padding: 8px 12px;
    line-height: 1.4;
  }
}
</style>
