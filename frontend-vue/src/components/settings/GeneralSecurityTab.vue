<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import { validateX25519KeyInput } from '@/api/backups';
import {
  updateWorkspaceSettings,
  verifyTotp,
  type UpdateWorkspaceSettingsRequest,
  type WorkspaceSettingsDto,
} from '@/api/settings';
import { useAuthStore } from '@/stores/authStore';
import { useAppStore } from '@/stores/appStore';
import StatusDot from '@/components/common/StatusDot.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';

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
const wsNameId = `set-wsname-${useId()}`;
const pubKeyId = `set-pubkey-${useId()}`;
const sloTargetId = `set-slotgt-${useId()}`;
const sloWindowId = `set-slowin-${useId()}`;
const sloTargetErrId = `set-slotgt-err-${useId()}`;
const sloWindowErrId = `set-slowin-err-${useId()}`;
const disPwId = `set-dispw-${useId()}`;
const disCodeId = `set-discode-${useId()}`;

const wsName = ref('');
const x25519PublicKey = ref('');
const sloTargetPct = ref('99.9');
const sloWindowDays = ref('30');
const requireMfa = ref(false);
const requireFourEyes = ref(false);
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
    keyError.value ||
    sloTargetError.value ||
    sloWindowError.value ||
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
    const wasMfa = Boolean(props.settings?.require_mfa);
    const wasFourEyes = Boolean(props.settings?.require_four_eyes);
    if (props.settings?.require_mfa !== undefined || requireMfa.value !== wasMfa) {
      payload.require_mfa = requireMfa.value;
    }
    if (props.settings?.require_four_eyes !== undefined || requireFourEyes.value !== wasFourEyes) {
      payload.require_four_eyes = requireFourEyes.value;
    }
    let stepUpToken: string | undefined;
    if ((wasFourEyes && !requireFourEyes.value) || (wasMfa && !requireMfa.value)) {
      const wsId = props.settings?.workspace_id ?? auth.workspaceId;
      const token = await app.requestStepUp({
        actionSummary: 'Downgrade Workspace Security Policy',
        resourceId: wsId,
        action: 'settings.security_downgrade',
        targetId: wsId,
      });
      if (!token) return;
      stepUpToken = token;
    }
    const res = await updateWorkspaceSettings(payload, stepUpToken);
    emit('updated', res.data);
    wsNotice.value = 'Workspace defaults updated.';
  } catch (err) {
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
        <div class="setting-row">
          <span class="field-label">Workspace ID (RLS Scope)</span>
          <div class="copy-row">
            <code class="input input-sm font-mono readonly-box">{{ settings.workspace_id }}</code>
            <button type="button" class="btn btn-secondary btn-sm" @click="copyWorkspaceId">
              <BaseIcon :name="copiedWsId ? 'check' : 'copy'" :size="14" />
              <span>{{ copiedWsId ? 'Copied' : 'Copy' }}</span>
            </button>
          </div>
        </div>

        <div class="setting-row">
          <label :for="wsNameId" class="field-label">Workspace Name</label>
          <input :id="wsNameId" v-model="wsName" type="text" class="input" maxlength="120" required />
        </div>

        <div class="setting-row">
          <span class="field-label">Partition Retention Summary</span>
          <div class="retention-pills font-mono">
            <span class="badge badge-neutral">node_metrics_raw: {{ settings.retention.raw_metrics_days }}d</span>
            <span class="badge badge-neutral">node_metrics_1m: {{ settings.retention.metrics_1m_days }}d</span>
            <span class="badge badge-neutral">audit_events: {{ settings.retention.audit_events_days }}d</span>
          </div>
        </div>

        <div class="setting-row">
          <label :for="pubKeyId" class="field-label">Workspace X25519 Backup Public Key (32-byte hex or base64)</label>
          <input :id="pubKeyId" v-model="x25519PublicKey" type="text" class="input font-mono" autocomplete="off" />
          <span class="helper-copy">Only the public key is stored here; the X25519 private key stays strictly offline.</span>
          <span v-if="keyError" class="field-err" role="alert">{{ keyError }}</span>
        </div>

        <div class="slo-grid">
          <div class="setting-row">
            <label :for="sloTargetId" class="field-label">SLO Availability Target (%)</label>
            <input
              :id="sloTargetId"
              v-model="sloTargetPct"
              type="number"
              step="any"
              min="0.001"
              max="100"
              required
              class="input font-mono"
              data-testid="slo-target-input"
              :aria-invalid="Boolean(sloTargetError)"
              :aria-describedby="sloTargetError ? sloTargetErrId : undefined"
            />
            <span class="helper-copy">Effective availability objective (&gt; 0 to 100%).</span>
            <span v-if="sloTargetError" :id="sloTargetErrId" class="field-err" role="alert">{{ sloTargetError }}</span>
          </div>

          <div class="setting-row">
            <label :for="sloWindowId" class="field-label">SLO Rolling Window (days)</label>
            <input
              :id="sloWindowId"
              v-model="sloWindowDays"
              type="number"
              step="1"
              min="1"
              max="365"
              required
              class="input font-mono"
              data-testid="slo-window-input"
              :aria-invalid="Boolean(sloWindowError)"
              :aria-describedby="sloWindowError ? sloWindowErrId : undefined"
            />
            <span class="helper-copy">Evaluation horizon in days (1–365).</span>
            <span v-if="sloWindowError" :id="sloWindowErrId" class="field-err" role="alert">{{ sloWindowError }}</span>
          </div>
        </div>

        <div class="guard-checks">
          <label class="guard-check">
            <input v-model="requireMfa" type="checkbox" data-testid="require-mfa-checkbox" />
            <span>Require Workspace MFA (TOTP) for all members</span>
          </label>
          <label class="guard-check">
            <input v-model="requireFourEyes" type="checkbox" data-testid="require-four-eyes-checkbox" />
            <span>Require 4-Eyes Dual-Admin Approval on high-risk actions</span>
          </label>
        </div>

        <div class="form-actions">
          <button
            type="submit"
            class="btn btn-primary btn-sm"
            :disabled="savingWs || Boolean(keyError || sloTargetError || sloWindowError)"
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
          <div class="setting-row">
            <label :for="disPwId" class="field-label">Current Password</label>
            <input :id="disPwId" v-model="disablePassword" type="password" class="input" autocomplete="current-password" required />
          </div>
          <div class="setting-row">
            <label :for="disCodeId" class="field-label">Current 6-Digit Authenticator Code</label>
            <input :id="disCodeId" v-model="disableCode" type="text" inputmode="numeric" maxlength="6" class="input font-mono" required />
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
.gen-stack { display: flex; flex-direction: column; gap: 16px; max-width: 620px; }
.settings-card { padding: 16px; display: flex; flex-direction: column; gap: 12px; }
.card-title { font-size: var(--text-title-sm); font-weight: 600; }
.setting-form { display: flex; flex-direction: column; gap: 12px; }
.setting-row { display: flex; flex-direction: column; gap: 5px; }
.slo-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.guard-checks { display: flex; flex-direction: column; gap: 6px; font-size: var(--text-body-sm); }
.guard-check { display: inline-flex; align-items: center; gap: 8px; cursor: pointer; }
.copy-row { display: flex; align-items: center; gap: 8px; }
.readonly-box { display: flex; align-items: center; overflow-x: auto; }
.retention-pills { display: flex; gap: 6px; flex-wrap: wrap; }
.helper-copy { font-size: 11px; color: var(--text-muted); }
.field-err { font-size: var(--text-caption); color: var(--color-status-offline); }
.sec-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.form-actions { display: flex; justify-content: flex-start; gap: 8px; }
.notice-banner { padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.disable-wrap { display: flex; flex-direction: column; gap: 10px; }
@media (max-width: 767.98px) {
  .slo-grid { grid-template-columns: 1fr; }
}
</style>
