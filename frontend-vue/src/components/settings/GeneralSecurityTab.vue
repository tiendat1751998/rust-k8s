<script setup lang="ts">
import { computed, onUnmounted, reactive, ref, useId, watch } from 'vue';
import { validateX25519KeyInput } from '@/api/backups';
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
const uid = useId();
const wsNameId = `set-wsname-${uid}`;
const pubKeyId = `set-pubkey-${uid}`;
const pubKeyErrId = `set-pubkey-err-${uid}`;
const sloTargetId = `set-slotgt-${uid}`;
const sloWindowId = `set-slowin-${uid}`;
const sloTargetErrId = `set-slotgt-err-${uid}`;
const sloWindowErrId = `set-slowin-err-${uid}`;
const requireMfaId = `set-reqmfa-${uid}`;
const requireFourEyesId = `set-req4eyes-${uid}`;
const approvalReqId = `set-approvalid-${uid}`;
const approvalReqErrId = `set-approvalid-err-${uid}`;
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
  legend: string;
  specs: readonly Tier3FieldSpec[];
}[] = [
  {
    id: 'security',
    legend: 'Security & Session TTLs',
    specs: TIER3_SETTINGS_SPECS.filter((s) => s.category === 'security'),
  },
  {
    id: 'operations',
    legend: 'Operations & Terminal Policies',
    specs: TIER3_SETTINGS_SPECS.filter((s) => s.category === 'operations'),
  },
];

const wsName = ref('');
const x25519PublicKey = ref('');
const sloTargetPct = ref('99.9');
const sloWindowDays = ref('30');
const requireMfa = ref(false);
const requireFourEyes = ref(false);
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
    requireFourEyes.value = Boolean(s.require_four_eyes);
    if (!s.require_four_eyes) {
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

const approvalReqError = computed(() => {
  if (!props.settings?.require_four_eyes) return null;
  const trimmed = approvalRequestId.value.trim();
  if (!trimmed) return null;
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

const isSecurityDowngrade = computed(() => {
  const s = props.settings;
  if (!s) return false;
  if (Boolean(s.require_mfa) && !requireMfa.value) return true;
  if (Boolean(s.require_four_eyes) && !requireFourEyes.value) return true;
  for (const spec of TIER3_SETTINGS_SPECS) {
    if (spec.downgradeOn === 'none') continue;
    const next = parseTier3Integer(tier3Values[spec.key]);
    if (next === null || !Number.isInteger(next)) continue;
    const prev = s[spec.key] ?? spec.defaultValue;
    if (spec.downgradeOn === 'increase' && next > prev) return true;
    if (spec.downgradeOn === 'decrease' && next < prev) return true;
  }
  return false;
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
        });
        if (!token) return;
        stepUpToken = token;
      }

      saveController?.abort();
      saveController = new AbortController();
      const approvalId =
        props.settings.require_four_eyes && approvalRequestId.value.trim()
          ? approvalRequestId.value.trim()
          : undefined;
      const res = await updateWorkspaceSettings(
        payload,
        stepUpToken,
        approvalId,
        saveController.signal,
      );
      approvalRequestId.value = '';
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
  <div class="gen-stack">
    <section v-if="isAdmin && settings" class="card settings-card">
      <h2 class="card-title">Workspace Preferences &amp; X25519 Backup Key</h2>

      <div v-if="wsNotice" class="notice-banner" role="status">{{ wsNotice }}</div>
      <div v-if="wsError" class="alert-banner" role="alert">{{ wsError }}</div>

      <form class="setting-form" @submit.prevent="saveGeneralSettings">
        <div class="setting-section">
          <div class="setting-row-h is-wide">
            <div class="setting-row-info">
              <span class="setting-row-label">Workspace ID</span>
              <span class="helper-copy">Row-level isolation scope injected on tenant API calls.</span>
            </div>
            <div class="setting-row-control is-wide">
              <div class="copy-row">
                <code class="input input-sm font-mono readonly-box">{{ settings.workspace_id }}</code>
                <button type="button" class="btn btn-secondary btn-sm" @click="copyWorkspaceId">
                  <BaseIcon :name="copiedWsId ? 'check' : 'copy'" :size="14" />
                  <span>{{ copiedWsId ? 'Copied' : 'Copy' }}</span>
                </button>
              </div>
            </div>
          </div>

          <div class="setting-row-h is-wide">
            <div class="setting-row-info">
              <label :for="wsNameId" class="setting-row-label">Workspace Name</label>
              <span class="helper-copy">Displayed in the sidebar workspace switcher across sessions.</span>
            </div>
            <div class="setting-row-control is-wide">
              <input :id="wsNameId" v-model="wsName" :name="wsNameId" type="text" class="input input-sm" maxlength="120" required />
            </div>
          </div>

          <div class="setting-row-h is-wide">
            <div class="setting-row-info">
              <span class="setting-row-label">Partition Retention Summary</span>
              <span class="helper-copy">Active database retention horizons for telemetry and audit records.</span>
            </div>
            <div class="setting-row-control is-wide">
              <div class="retention-pills font-mono">
                <span class="badge badge-neutral">Raw Telemetry: {{ settings.retention.raw_metrics_days }}d</span>
                <span class="badge badge-neutral">1m Rollups: {{ settings.retention.metrics_1m_days }}d</span>
                <span class="badge badge-neutral">Audit Ledger: {{ settings.retention.audit_events_days }}d</span>
              </div>
            </div>
          </div>

          <div class="setting-row-h is-wide">
            <div class="setting-row-info">
              <label :for="pubKeyId" class="setting-row-label">Workspace X25519 Backup Public Key</label>
              <span class="helper-copy">32-byte hex or base64 public key; the private recovery key stays strictly offline.</span>
              <span v-if="keyError" :id="pubKeyErrId" class="field-err" role="alert">{{ keyError }}</span>
            </div>
            <div class="setting-row-control is-wide">
              <input
                :id="pubKeyId"
                v-model="x25519PublicKey"
                :name="pubKeyId"
                type="text"
                class="input input-sm font-mono"
                autocomplete="off"
                :aria-invalid="Boolean(keyError)"
                :aria-describedby="keyError ? pubKeyErrId : undefined"
              />
            </div>
          </div>
        </div>

        <fieldset class="setting-fieldset">
          <legend class="fieldset-legend">SLO &amp; Governance Controls</legend>

          <div class="setting-row-h">
            <div class="setting-row-info">
              <label :for="sloTargetId" class="setting-row-label">SLO Availability Target (%)</label>
              <span class="helper-copy">Effective availability objective (&gt; 0 to 100%).</span>
              <span v-if="sloTargetError" :id="sloTargetErrId" class="field-err" role="alert">{{ sloTargetError }}</span>
            </div>
            <div class="setting-row-control">
              <input
                :id="sloTargetId"
                v-model="sloTargetPct"
                :name="sloTargetId"
                type="number"
                step="any"
                min="0.001"
                max="100"
                required
                class="input input-sm font-mono text-right tier3-num-input"
                data-testid="slo-target-input"
                :aria-invalid="Boolean(sloTargetError)"
                :aria-describedby="sloTargetError ? sloTargetErrId : undefined"
              />
            </div>
          </div>

          <div class="setting-row-h">
            <div class="setting-row-info">
              <label :for="sloWindowId" class="setting-row-label">SLO Rolling Window (days)</label>
              <span class="helper-copy">Evaluation horizon in days (1–365).</span>
              <span v-if="sloWindowError" :id="sloWindowErrId" class="field-err" role="alert">{{ sloWindowError }}</span>
            </div>
            <div class="setting-row-control">
              <input
                :id="sloWindowId"
                v-model="sloWindowDays"
                :name="sloWindowId"
                type="number"
                step="1"
                min="1"
                max="365"
                required
                class="input input-sm font-mono text-right tier3-num-input"
                data-testid="slo-window-input"
                :aria-invalid="Boolean(sloWindowError)"
                :aria-describedby="sloWindowError ? sloWindowErrId : undefined"
              />
            </div>
          </div>

          <div class="guard-checks">
            <div class="guard-check">
              <input
                :id="requireMfaId"
                v-model="requireMfa"
                :name="requireMfaId"
                type="checkbox"
                data-testid="require-mfa-checkbox"
              />
              <label :for="requireMfaId" class="guard-label">Require Workspace MFA (TOTP) for all members</label>
            </div>
            <div class="guard-check">
              <input
                :id="requireFourEyesId"
                v-model="requireFourEyes"
                :name="requireFourEyesId"
                type="checkbox"
                data-testid="require-four-eyes-checkbox"
              />
              <label :for="requireFourEyesId" class="guard-label">Require 4-Eyes Dual-Admin Approval on high-risk actions</label>
            </div>
          </div>
        </fieldset>

        <fieldset v-for="group in tier3Fieldsets" :key="group.id" class="setting-fieldset">
          <legend class="fieldset-legend">{{ group.legend }}</legend>
          <div class="policy-rows">
            <div v-for="spec in group.specs" :key="spec.key" class="setting-row-h">
              <div class="setting-row-info">
                <label :for="tier3Ids[spec.key].inputId" class="setting-row-label">{{ spec.label }}</label>
                <span class="helper-copy">{{ spec.hint }}</span>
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
                <input
                  :id="tier3Ids[spec.key].inputId"
                  v-model="tier3Values[spec.key]"
                  :name="tier3Ids[spec.key].inputId"
                  type="number"
                  step="1"
                  :min="spec.min"
                  :max="spec.max"
                  required
                  class="input input-sm font-mono text-right tier3-num-input"
                  :data-testid="`setting-${spec.key}`"
                  :aria-invalid="Boolean(tier3Errors[spec.key])"
                  :aria-describedby="tier3Errors[spec.key] ? tier3Ids[spec.key].errId : undefined"
                />
              </div>
            </div>
          </div>
        </fieldset>

        <div v-if="settings.require_four_eyes" class="setting-row-h is-wide">
          <div class="setting-row-info">
            <label :for="approvalReqId" class="setting-row-label">
              4-Eyes Approval Request ID (optional UUID)
            </label>
            <span class="helper-copy">
              Sent as <code>X-Approval-Request-Id</code> when relaxing security policies under 4-Eyes governance; leave blank for operational edits.
            </span>
            <span v-if="approvalReqError" :id="approvalReqErrId" class="field-err" role="alert">
              {{ approvalReqError }}
            </span>
          </div>
          <div class="setting-row-control is-wide">
            <input
              :id="approvalReqId"
              v-model="approvalRequestId"
              :name="approvalReqId"
              type="text"
              class="input input-sm font-mono"
              placeholder="01935a7b-4f10-7000-8000-000000000042"
              autocomplete="off"
              data-testid="approval-request-id-input"
              :aria-invalid="Boolean(approvalReqError)"
              :aria-describedby="approvalReqError ? approvalReqErrId : undefined"
            />
          </div>
        </div>

        <div v-if="isSecurityDowngrade" class="downgrade-hint" role="status">
          Security relaxation detected — Step-Up TOTP verification{{
            settings.require_four_eyes ? ' (and 4-Eyes approval when required by workspace policy)' : ''
          }} will be prompted on save.
        </div>

        <div class="form-actions">
          <button
            type="submit"
            class="btn btn-primary btn-sm"
            :disabled="savingWs || !wsName.trim() || hasValidationErrors"
          >
            <span v-if="savingWs" class="spinner" aria-hidden="true" />
            <span>Save Defaults</span>
          </button>
        </div>
      </form>
    </section>

    <section class="card settings-card">
      <div class="sec-head">
        <div>
          <h2 class="card-title">Personal Two-Factor Authentication (TOTP)</h2>
          <p class="helper-copy">Required for Step-Up verification on Host PTY, Node Drain, and Live Backup Restore.</p>
        </div>
        <StatusDot
          :status="auth.user?.totp_enabled ? 'enabled' : 'pending'"
          :label="auth.user?.totp_enabled ? 'Enabled' : 'Not Enrolled'"
        />
      </div>

      <div v-if="totpNotice" class="notice-banner" role="status">{{ totpNotice }}</div>
      <div v-if="totpError" class="alert-banner" role="alert">{{ totpError }}</div>

      <div v-if="!auth.user?.totp_enabled" class="form-actions">
        <button type="button" class="btn btn-primary btn-sm" data-testid="enroll-totp-btn" @click="emit('open-enroll')">
          Enroll 2FA
        </button>
      </div>

      <div v-else class="disable-wrap">
        <button v-if="!disableOpen" type="button" class="btn btn-danger btn-sm" @click="disableOpen = true">
          Disable 2FA
        </button>
        <form v-else class="setting-form" @submit.prevent="submitDisableTotp">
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
            <button type="button" class="btn btn-secondary btn-sm" @click="disableOpen = false">Cancel</button>
            <button type="submit" class="btn btn-danger btn-sm" :disabled="disablingTotp">
              Confirm Disable 2FA
            </button>
          </div>
        </form>
      </div>
    </section>
  </div>
</template>

<style scoped>
.gen-stack { display: flex; flex-direction: column; gap: 16px; max-width: 100%; width: 100%; min-width: 0; }
.settings-card { padding: 18px 20px; display: flex; flex-direction: column; gap: 14px; min-width: 0; }
.card-title { font-size: var(--text-title-sm); font-weight: 600; }
.setting-form { display: flex; flex-direction: column; gap: 18px; min-width: 0; }
.setting-section,
.policy-rows { display: flex; flex-direction: column; min-width: 0; }
.setting-row { display: flex; flex-direction: column; gap: 5px; min-width: 0; }
.setting-row-h {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 160px;
  align-items: start;
  gap: 16px;
  padding: 10px 0;
  border-bottom: 1px solid var(--color-border-subtle);
  min-width: 0;
}
.setting-row-h:last-child { border-bottom: 0; }
.setting-row-h.is-wide { grid-template-columns: minmax(0, 1fr) minmax(240px, 340px); }
.setting-row-info { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.setting-row-label { font-size: var(--text-body-sm); font-weight: 500; color: var(--text-primary); }
.setting-row-control { display: flex; justify-content: flex-end; min-width: 0; }
.setting-row-control.is-wide { display: block; width: 100%; }
.tier3-num-input { width: 150px; max-width: 100%; text-align: right; }
.totp-disable-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; min-width: 0; }
.setting-fieldset {
  min-width: 0;
  width: 100%;
  margin: 0;
  padding: 0;
  border: 0;
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.fieldset-legend {
  width: 100%;
  padding: 0 0 8px;
  margin-bottom: 2px;
  border-bottom: 1px solid var(--color-border-strong);
  font-family: var(--font-mono);
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--text-muted);
}
.guard-checks { display: flex; flex-direction: column; gap: 8px; padding: 10px 0 4px; font-size: var(--text-body-sm); }
.guard-check { display: inline-flex; align-items: center; gap: 8px; }
.guard-label { cursor: pointer; color: var(--text-primary); }
.copy-row { display: flex; align-items: center; gap: 8px; min-width: 0; }
.readonly-box { display: flex; align-items: center; overflow-x: auto; min-width: 0; }
.retention-pills { display: flex; gap: 6px; flex-wrap: wrap; justify-content: flex-end; }
.helper-copy { font-size: 11.5px; color: var(--text-muted); line-height: 1.4; overflow-wrap: anywhere; }
.field-err { font-size: var(--text-caption); color: var(--color-status-offline); margin-top: 2px; }
.sec-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.form-actions { display: flex; justify-content: flex-start; gap: 8px; padding-top: 4px; }
.notice-banner { padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.downgrade-hint {
  padding: 8px 12px;
  border-radius: var(--rounded-md);
  background-color: var(--color-status-warning-bg);
  border: 1px solid var(--color-status-warning-border);
  color: var(--color-status-warning);
  font-size: var(--text-caption);
}
.disable-wrap { display: flex; flex-direction: column; gap: 10px; }
@media (max-width: 767.98px) {
  .setting-row-h.is-wide { grid-template-columns: 1fr; gap: 8px; }
  .retention-pills { justify-content: flex-start; }
  .totp-disable-grid { grid-template-columns: 1fr; }
}
@media (max-width: 639.98px) {
  .setting-row-h { grid-template-columns: 1fr; gap: 8px; }
  .setting-row-control { justify-content: flex-start; }
  .tier3-num-input { width: 100%; text-align: left; }
}
</style>
