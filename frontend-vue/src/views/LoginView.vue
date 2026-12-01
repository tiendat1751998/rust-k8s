<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { apiClient, ApiError, type LoginResult, type PublicOidcProviderDto } from '@/api/client';
import type { TotpEnrollResponse, TotpVerifyResponse } from '@/api/settings';
import { isSafeRedirect } from '@/router';
import { useAuthStore } from '@/stores/authStore';
import { useAppStore } from '@/stores/appStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import StatusDot from '@/components/common/StatusDot.vue';

const route = useRoute();
const router = useRouter();
const auth = useAuthStore();
const app = useAppStore();

const step = ref<'credentials' | 'mfa' | 'enroll'>('credentials');
const recoveryMode = ref(false);
const username = ref('');
const password = ref('');
const showPassword = ref(false);
const rememberSession = ref(false);
const mfaChallengeToken = ref('');
const mfaCode = ref('');
const recoveryCode = ref('');
const oidcProviders = ref<PublicOidcProviderDto[]>([]);
const oidcEnrollToken = ref('');
const enrollLoading = ref(false);
const enrollData = ref<TotpEnrollResponse | null>(null);
const enrollCode = ref('');
const enrollConfirmed = ref(false);
const enrollCopied = ref(false);
const submitting = ref(false);
const errorMessage = ref<string | null>(null);
const cooldownSeconds = ref(0);
const healthStatus = ref<'online' | 'pending' | 'offline'>('pending');

let cooldownTimer: ReturnType<typeof setInterval> | null = null;
let enrollCopyTimer: ReturnType<typeof setTimeout> | null = null;
let healthController: AbortController | null = null;
let enrollController: AbortController | null = null;

const healthLabel = computed(() =>
  healthStatus.value === 'online'
    ? 'Control Plane Online'
    : healthStatus.value === 'offline'
      ? 'Control Plane Unreachable'
      : 'Checking Control Plane...',
);

const isStep1Disabled = computed(
  () => submitting.value || cooldownSeconds.value > 0 || !username.value.trim() || !password.value,
);

const isStep2Disabled = computed(() => {
  if (submitting.value || cooldownSeconds.value > 0) return true;
  return recoveryMode.value
    ? !recoveryCode.value.trim()
    : mfaCode.value.replace(/\D/g, '').length !== 6;
});

const isEnrollDisabled = computed(
  () => submitting.value || cooldownSeconds.value > 0 || enrollCode.value.replace(/\D/g, '').length !== 6,
);

function buildOidcStartHref(slug: string): string {
  const target = route.query.redirect;
  const safeRedirect = isSafeRedirect(target) ? target : '/';
  return `/api/v1/auth/oidc/${encodeURIComponent(slug)}/start?mode=browser&redirect=${encodeURIComponent(safeRedirect)}`;
}

function clearCooldown(): void {
  if (cooldownTimer) {
    clearInterval(cooldownTimer);
    cooldownTimer = null;
  }
}

function startCooldown(seconds: number): void {
  clearCooldown();
  cooldownSeconds.value = Math.max(1, seconds);
  cooldownTimer = setInterval(() => {
    cooldownSeconds.value = Math.max(0, cooldownSeconds.value - 1);
    if (cooldownSeconds.value === 0) clearCooldown();
  }, 1000);
}

function wipeEnrollSecrets(): void {
  oidcEnrollToken.value = '';
  enrollData.value = null;
  enrollCode.value = '';
  enrollConfirmed.value = false;
  enrollCopied.value = false;
  enrollLoading.value = false;
}

function backToCredentials(): void {
  enrollController?.abort();
  wipeEnrollSecrets();
  mfaChallengeToken.value = '';
  mfaCode.value = '';
  recoveryCode.value = '';
  recoveryMode.value = false;
  errorMessage.value = null;
  step.value = 'credentials';
}

async function finishLogin(res: LoginResult): Promise<void> {
  if (!res.accessToken) {
    errorMessage.value = 'Invalid credentials or expired code.';
    return;
  }
  auth.setSession(res.accessToken, res.user);
  try {
    auth.setUser(await apiClient.fetchMe());
  } catch (err) {
    auth.clearSession();
    throw err;
  }
  const target = route.query.redirect;
  await router.replace(isSafeRedirect(target) ? target : '/');
}

function handleAuthFailure(err: unknown): void {
  if (err instanceof ApiError) {
    if (err.status === 429 || err.code === 'RATE_LIMITED') {
      const wait = err.retryAfterSeconds ?? 30;
      startCooldown(wait);
      errorMessage.value = `Too many authentication attempts. Retry in ${wait}s.`;
      return;
    }
    errorMessage.value =
      err.status === 401 || err.status === 400
        ? 'Invalid credentials or expired code.'
        : err.message || 'Authentication service unavailable.';
    return;
  }
  errorMessage.value = 'Unable to reach control plane — check connection.';
}

async function startOidcTotpEnroll(): Promise<void> {
  if (!oidcEnrollToken.value) return;
  enrollController?.abort();
  enrollController = new AbortController();
  enrollLoading.value = true;
  errorMessage.value = null;
  try {
    const res = await apiClient.request<TotpEnrollResponse>('/api/v1/auth/totp/enroll', {
      method: 'POST',
      headers: { Authorization: `Bearer ${oidcEnrollToken.value}` },
      signal: enrollController.signal,
      skipAuth: true,
      skipAuthRefresh: true,
      skipStepUp: true,
    });
    enrollData.value = res.data;
  } catch (err) {
    if ((err as { name?: string }).name === 'AbortError') return;
    if (err instanceof ApiError && (err.status === 401 || err.status === 400)) {
      errorMessage.value = 'Enrollment session expired or invalid. Please sign in again.';
    } else {
      handleAuthFailure(err);
    }
  } finally {
    enrollLoading.value = false;
  }
}

async function submitOidcTotpVerify(): Promise<void> {
  if (isEnrollDisabled.value || !oidcEnrollToken.value) return;
  const clean = enrollCode.value.replace(/\D/g, '').slice(0, 6);
  submitting.value = true;
  errorMessage.value = null;
  try {
    const res = await apiClient.request<TotpVerifyResponse>('/api/v1/auth/totp/verify', {
      method: 'POST',
      headers: { Authorization: `Bearer ${oidcEnrollToken.value}` },
      body: JSON.stringify({ code: clean }),
      skipAuth: true,
      skipAuthRefresh: true,
      skipStepUp: true,
    });
    if (res.data?.totp_enabled) {
      enrollConfirmed.value = true;
      oidcEnrollToken.value = '';
      enrollCode.value = '';
      if (enrollData.value) {
        enrollData.value = { ...enrollData.value, secret_base32: '', otpauth_uri: '' };
      }
    }
  } catch (err) {
    handleAuthFailure(err);
  } finally {
    submitting.value = false;
  }
}

async function copyEnrollRecoveryCodes(): Promise<void> {
  if (!enrollData.value) return;
  try {
    await navigator.clipboard.writeText(enrollData.value.recovery_codes.join('\n'));
    enrollCopied.value = true;
    if (enrollCopyTimer) clearTimeout(enrollCopyTimer);
    enrollCopyTimer = setTimeout(() => {
      enrollCopied.value = false;
    }, 2000);
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Clipboard copy unavailable.';
  }
}

async function submitCredentials(): Promise<void> {
  if (isStep1Disabled.value) return;
  submitting.value = true;
  errorMessage.value = null;
  try {
    const res = await apiClient.login({
      email: username.value.trim(),
      password: password.value,
      remember_session: rememberSession.value,
    });
    if (res.mfaRequired && res.mfaChallengeToken) {
      mfaChallengeToken.value = res.mfaChallengeToken;
      mfaCode.value = '';
      recoveryCode.value = '';
      recoveryMode.value = false;
      step.value = 'mfa';
      return;
    }
    await finishLogin(res);
  } catch (err) {
    handleAuthFailure(err);
  } finally {
    submitting.value = false;
  }
}

async function submitMfa(): Promise<void> {
  if (isStep2Disabled.value) return;
  submitting.value = true;
  errorMessage.value = null;
  const code = recoveryMode.value
    ? recoveryCode.value.trim()
    : mfaCode.value.replace(/\D/g, '').slice(0, 6);
  try {
    await finishLogin(await apiClient.loginMfa({ mfa_challenge_token: mfaChallengeToken.value, code }));
  } catch (err) {
    handleAuthFailure(err);
  } finally {
    submitting.value = false;
  }
}

function toggleRecoveryMode(): void {
  errorMessage.value = null;
  recoveryMode.value = !recoveryMode.value;
}

function handleEscape(): void {
  if (errorMessage.value) {
    errorMessage.value = null;
  } else if (recoveryMode.value) {
    recoveryMode.value = false;
  } else if (step.value === 'mfa' || (step.value === 'enroll' && !submitting.value)) {
    backToCredentials();
  }
}

function parseHashToken(rawHash: string, prefix: string): string | null {
  if (!rawHash.startsWith(prefix)) return null;
  const raw = rawHash.slice(prefix.length).trim();
  if (!raw) return null;
  try {
    return decodeURIComponent(raw).trim() || null;
  } catch {
    return raw;
  }
}

function consumeOidcCallbackState(): void {
  if (typeof window !== 'undefined') {
    const rawHash = window.location.hash || route.hash || '';
    const mfaToken = parseHashToken(rawHash, '#oidc_mfa=');
    if (mfaToken) {
      window.history.replaceState(null, '', window.location.pathname + window.location.search);
      mfaChallengeToken.value = mfaToken;
      mfaCode.value = '';
      recoveryCode.value = '';
      recoveryMode.value = false;
      errorMessage.value = null;
      step.value = 'mfa';
      return;
    }
    const enrollToken = parseHashToken(rawHash, '#oidc_enroll=');
    if (enrollToken) {
      window.history.replaceState(null, '', window.location.pathname + window.location.search);
      wipeEnrollSecrets();
      oidcEnrollToken.value = enrollToken;
      errorMessage.value = null;
      step.value = 'enroll';
      void startOidcTotpEnroll();
      return;
    }
  }
  const oidcErr = route.query.oidc_error;
  const hasOidcError = Array.isArray(oidcErr)
    ? oidcErr.some((v) => Boolean(v && String(v).trim()))
    : Boolean(oidcErr && String(oidcErr).trim());
  if (hasOidcError) {
    errorMessage.value = 'Single sign-on authentication failed or expired. Please try again.';
  }
}

onMounted(async () => {
  consumeOidcCallbackState();
  healthController = new AbortController();
  const [healthy, providers] = await Promise.all([
    apiClient.checkHealth(healthController.signal),
    apiClient.listOidcProviders(healthController.signal).catch(() => []),
  ]);
  healthStatus.value = healthy ? 'online' : 'offline';
  oidcProviders.value = providers;
});

onUnmounted(() => {
  clearCooldown();
  if (enrollCopyTimer) clearTimeout(enrollCopyTimer);
  healthController?.abort();
  enrollController?.abort();
  wipeEnrollSecrets();
});
</script>

<template>
  <div class="login-page" @keydown.esc="handleEscape">
    <div class="login-mobile-bar">
      <span class="font-semibold">Enterprise Access</span>
      <span class="badge badge-neutral font-mono">TLS 1.3</span>
    </div>

    <div class="login-container">
      <aside class="login-status-panel">
        <div class="panel-top-row">
          <div class="login-wordmark">
            <BaseIcon name="shield" :size="20" class="brand-icon" />
            <span class="font-mono font-semibold">k8sagents-rust</span>
          </div>
          <button
            type="button"
            class="btn btn-ghost btn-xs"
            :aria-label="app.theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'"
            @click="app.toggleTheme()"
          >
            <BaseIcon :name="app.theme === 'dark' ? 'sun' : 'moon'" :size="15" />
          </button>
        </div>

        <h1 class="panel-heading">Zero-SSH Infrastructure Control Plane</h1>
        <p class="panel-summary">
          Unified Linux, Docker, Swarm, and Kubernetes operations backed by PostgreSQL 16 RLS.
        </p>

        <ul class="capability-list">
          <li>Outbound WSS Agents (zero edge ports)</li>
          <li>RLS Multi-Workspace Isolation</li>
          <li>30s Step-Up TOTP Governance</li>
        </ul>

        <div class="health-row">
          <StatusDot :status="healthStatus" :label="healthLabel" />
        </div>
      </aside>

      <main class="card login-card">
        <header>
          <h2 class="card-title">
            {{
              step === 'credentials'
                ? 'Sign In to Console'
                : step === 'mfa'
                  ? 'Two-Factor Verification'
                  : 'Enroll Two-Factor Authentication'
            }}
          </h2>
          <p class="card-subtitle">
            {{
              step === 'credentials'
                ? 'Authenticate with your workspace credentials.'
                : step === 'mfa'
                  ? recoveryMode
                    ? 'Enter a single-use backup recovery code.'
                    : 'Enter the 6-digit code from your authenticator app.'
                  : 'Your workspace policy requires 2FA before completing SSO sign-in.'
            }}
          </p>
        </header>

        <div
          v-if="errorMessage || cooldownSeconds > 0"
          id="login-error-alert"
          class="alert-banner login-alert"
          role="alert"
        >
          <BaseIcon name="alert-circle" :size="16" />
          <span>
            {{
              cooldownSeconds > 0
                ? `Too many authentication attempts. Retry in ${cooldownSeconds}s.`
                : errorMessage
            }}
          </span>
        </div>

        <template v-if="step === 'credentials'">
          <form class="auth-form" @submit.prevent="submitCredentials">
            <div class="field-group">
              <label for="username" class="field-label">Email / Username</label>
              <input
                id="username"
                v-model="username"
                type="text"
                autocomplete="username"
                class="input"
                placeholder="admin@infrastructure.local"
                :aria-invalid="Boolean(errorMessage)"
                :aria-describedby="errorMessage ? 'login-error-alert' : undefined"
                :disabled="submitting"
              />
            </div>

            <div class="field-group">
              <label for="password" class="field-label">Password</label>
              <div class="password-wrap">
                <input
                  id="password"
                  v-model="password"
                  :type="showPassword ? 'text' : 'password'"
                  autocomplete="current-password"
                  class="input password-input"
                  :aria-invalid="Boolean(errorMessage)"
                  :aria-describedby="errorMessage ? 'login-error-alert' : undefined"
                  :disabled="submitting"
                />
                <button
                  type="button"
                  class="btn btn-ghost btn-xs toggle-pw-btn"
                  :aria-label="showPassword ? 'Hide password' : 'Show password'"
                  :aria-pressed="showPassword"
                  @click="showPassword = !showPassword"
                >
                  <BaseIcon :name="showPassword ? 'eye-off' : 'eye'" :size="15" />
                </button>
              </div>
            </div>

            <label for="remember-session" class="checkbox-row">
              <input id="remember-session" v-model="rememberSession" type="checkbox" />
              <span>Remember session</span>
            </label>

            <button type="submit" class="btn btn-primary btn-lg btn-full" :disabled="isStep1Disabled">
              <span v-if="submitting" class="spinner" aria-hidden="true" />
              <span>{{ submitting ? 'Authenticating...' : 'Sign In to Console' }}</span>
            </button>
          </form>

          <div v-if="oidcProviders.length > 0" class="sso-section">
            <div class="sso-divider" role="separator"><span>Or continue with SSO</span></div>
            <div class="sso-list">
              <a
                v-for="p in oidcProviders"
                :key="p.slug"
                :href="buildOidcStartHref(p.slug)"
                class="btn btn-secondary btn-lg btn-full sso-btn"
                data-testid="oidc-sso-btn"
              >
                <BaseIcon name="key-round" :size="16" />
                <span>Continue with {{ p.display_name }}</span>
              </a>
            </div>
          </div>
        </template>

        <form v-else-if="step === 'mfa'" class="auth-form" @submit.prevent="submitMfa">
          <div v-if="!recoveryMode" class="field-group">
            <label for="mfa-code" class="field-label">Authenticator Code</label>
            <input
              id="mfa-code"
              v-model="mfaCode"
              type="text"
              inputmode="numeric"
              maxlength="6"
              autocomplete="one-time-code"
              placeholder="000000"
              class="input otp-field font-mono"
              :aria-invalid="Boolean(errorMessage)"
              :disabled="submitting"
            />
          </div>

          <div v-else class="field-group">
            <label for="recovery-code" class="field-label">Recovery Code</label>
            <input
              id="recovery-code"
              v-model="recoveryCode"
              type="text"
              autocomplete="one-time-code"
              placeholder="xxxx-xxxx-xxxx"
              class="input font-mono"
              :aria-invalid="Boolean(errorMessage)"
              :disabled="submitting"
            />
          </div>

          <button type="submit" class="btn btn-primary btn-lg btn-full" :disabled="isStep2Disabled">
            <span v-if="submitting" class="spinner" aria-hidden="true" />
            <span>{{ recoveryMode ? 'Verify Recovery Code' : 'Verify Code' }}</span>
          </button>

          <div class="mfa-links">
            <button
              type="button"
              class="btn btn-ghost btn-sm"
              data-testid="toggle-recovery-mode"
              @click="toggleRecoveryMode"
            >
              {{ recoveryMode ? 'Back to authenticator code' : 'Use backup recovery code' }}
            </button>
            <button type="button" class="btn btn-ghost btn-sm" @click="backToCredentials">
              Back to sign in
            </button>
          </div>
        </form>

        <div v-else class="auth-form">
          <div v-if="enrollLoading" class="enroll-loading">
            <span class="spinner" aria-hidden="true" />
            <span>Generating encrypted TOTP secret...</span>
          </div>

          <template v-else-if="enrollData">
            <div v-if="enrollConfirmed" class="notice-banner" role="status">
              Two-factor authentication is now enabled. Save your recovery codes, then complete SSO sign-in below.
            </div>

            <div v-if="!enrollConfirmed && enrollData.secret_base32" class="enroll-card">
              <div class="enroll-field">
                <span class="field-label">Manual Secret (Base32)</span>
                <code class="enroll-code font-mono">{{ enrollData.secret_base32 }}</code>
              </div>
              <div class="enroll-field">
                <span class="field-label">otpauth:// URI</span>
                <code class="enroll-code enroll-uri font-mono">{{ enrollData.otpauth_uri }}</code>
              </div>
            </div>

            <div v-if="enrollData.recovery_codes.length > 0" class="enroll-card">
              <div class="rec-head">
                <span class="field-label">Recovery Codes (shown once)</span>
                <button type="button" class="btn btn-secondary btn-xs" @click="copyEnrollRecoveryCodes">
                  <BaseIcon :name="enrollCopied ? 'check' : 'copy'" :size="13" />
                  <span>{{ enrollCopied ? 'Copied' : 'Copy All' }}</span>
                </button>
              </div>
              <div class="rec-grid font-mono">
                <span v-for="code in enrollData.recovery_codes" :key="code" class="rec-pill">{{ code }}</span>
              </div>
            </div>

            <form v-if="!enrollConfirmed" class="auth-form enroll-verify-form" @submit.prevent="submitOidcTotpVerify">
              <div class="field-group">
                <label for="enroll-totp-code" class="field-label">Enter 6-Digit Code to Activate</label>
                <input
                  id="enroll-totp-code"
                  v-model="enrollCode"
                  type="text"
                  inputmode="numeric"
                  maxlength="6"
                  autocomplete="one-time-code"
                  placeholder="000000"
                  class="input otp-field font-mono"
                  :aria-invalid="Boolean(errorMessage)"
                  :disabled="submitting"
                />
              </div>
              <button type="submit" class="btn btn-primary btn-lg btn-full" :disabled="isEnrollDisabled">
                <span v-if="submitting" class="spinner" aria-hidden="true" />
                <span>Verify &amp; Enable 2FA</span>
              </button>
              <button type="button" class="btn btn-ghost btn-sm" :disabled="submitting" @click="backToCredentials">
                Back to sign in
              </button>
            </form>

            <div v-else class="sso-list">
              <a
                v-for="p in oidcProviders"
                :key="p.slug"
                :href="buildOidcStartHref(p.slug)"
                class="btn btn-primary btn-lg btn-full sso-btn"
                data-testid="oidc-sso-btn"
              >
                <BaseIcon name="key-round" :size="16" />
                <span>Continue with {{ p.display_name }}</span>
              </a>
              <button type="button" class="btn btn-secondary btn-lg btn-full" @click="backToCredentials">
                Back to Sign In
              </button>
            </div>
          </template>

          <div v-else class="mfa-links">
            <button v-if="oidcEnrollToken" type="button" class="btn btn-secondary btn-sm" @click="startOidcTotpEnroll">
              Retry Enrollment
            </button>
            <button type="button" class="btn btn-ghost btn-sm" @click="backToCredentials">
              Back to sign in
            </button>
          </div>
        </div>
      </main>
    </div>
  </div>
</template>

<style scoped>
.login-page {
  min-height: 100dvh;
  background-color: var(--bg-canvas);
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  padding: 24px 16px;
}

.login-mobile-bar { display: none; }
.login-container { width: 100%; max-width: 920px; display: flex; align-items: stretch; justify-content: center; gap: 32px; }
.login-status-panel { width: 380px; display: flex; flex-direction: column; justify-content: center; gap: 14px; }
.panel-top-row { display: flex; align-items: center; justify-content: space-between; }
.login-wordmark { display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-title-sm); }
.brand-icon { color: var(--color-primary); }
.panel-heading { font-size: var(--text-title-md); font-weight: 600; line-height: 1.3; }
.panel-summary { font-size: var(--text-body-sm); color: var(--text-secondary); }
.capability-list { margin: 0; padding-left: 18px; color: var(--text-secondary); font-size: var(--text-body-sm); display: flex; flex-direction: column; gap: 6px; }
.health-row { padding-top: 8px; border-top: 1px solid var(--color-border-subtle); }
.login-card { width: 420px; max-width: 100%; padding: 28px; }
.card-title { font-size: var(--text-title-sm); font-weight: 600; }
.card-subtitle { margin-top: 4px; font-size: var(--text-caption); color: var(--text-muted); }
.login-alert { margin-top: 14px; }
.auth-form { margin-top: 18px; display: flex; flex-direction: column; gap: 14px; }
.enroll-verify-form { margin-top: 0; }
.password-wrap { position: relative; }
.password-input { padding-right: 38px; }
.toggle-pw-btn { position: absolute; right: 4px; top: 50%; transform: translateY(-50%); }
.checkbox-row { display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-body-sm); color: var(--text-secondary); cursor: pointer; }
.otp-field { text-align: center; font-size: var(--text-title-sm); letter-spacing: 0.35em; }
.mfa-links { display: flex; justify-content: space-between; gap: 8px; flex-wrap: wrap; }

.sso-section { margin-top: 18px; display: flex; flex-direction: column; gap: 12px; }
.sso-divider {
  display: flex;
  align-items: center;
  gap: 10px;
  font-size: var(--text-caption);
  color: var(--text-muted);
}
.sso-divider::before,
.sso-divider::after {
  content: '';
  flex: 1;
  height: 1px;
  background-color: var(--color-border-subtle);
}
.sso-list { display: flex; flex-direction: column; gap: 8px; }
.sso-btn { text-decoration: none; }

.enroll-loading { display: flex; align-items: center; gap: 8px; color: var(--text-secondary); font-size: var(--text-body-sm); }
.enroll-card {
  padding: 12px;
  border-radius: var(--rounded-md);
  background-color: var(--bg-surface);
  border: 1px solid var(--color-border-subtle);
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.enroll-field { display: flex; flex-direction: column; gap: 4px; }
.enroll-code {
  padding: 6px 8px;
  border-radius: var(--rounded-sm);
  background-color: var(--bg-terminal);
  border: 1px solid var(--color-border-subtle);
  font-size: var(--text-caption);
}
.enroll-uri { word-break: break-all; }
.rec-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.rec-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 6px; }
.rec-pill {
  padding: 5px 8px;
  border-radius: var(--rounded-sm);
  background-color: var(--bg-terminal);
  border: 1px solid var(--color-border-subtle);
  font-size: var(--text-caption);
  text-align: center;
}
.notice-banner {
  padding: 8px 12px;
  border-radius: var(--rounded-md);
  background-color: var(--color-status-online-bg);
  border: 1px solid var(--color-border-subtle);
  font-size: var(--text-caption);
  color: var(--text-primary);
}

@media (max-width: 1023.98px) {
  .login-container { flex-direction: column; align-items: center; gap: 16px; }
  .login-status-panel {
    width: 420px;
    max-width: 100%;
    padding: 12px 16px;
    background-color: var(--bg-card);
    border: 1px solid var(--color-border-subtle);
    border-radius: var(--rounded-lg);
  }
  .panel-heading, .panel-summary, .capability-list { display: none; }
  .health-row { border-top: 0; padding-top: 0; }
}

@media (max-width: 767.98px) {
  .login-page { justify-content: flex-start; padding: 0 0 24px; }
  .login-mobile-bar {
    position: sticky;
    top: 0;
    width: 100%;
    height: 44px;
    padding: 0 16px;
    background-color: var(--bg-card);
    border-bottom: 1px solid var(--color-border-subtle);
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-size: var(--text-body-sm);
  }
  .login-container { padding: 16px 12px 0; }
  .login-card { width: 100%; padding: 20px; }
}
</style>
