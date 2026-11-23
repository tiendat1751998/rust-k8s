<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { apiClient, ApiError, type LoginResult } from '@/api/client';
import { useAuthStore } from '@/stores/authStore';
import { useAppStore } from '@/stores/appStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import StatusDot from '@/components/common/StatusDot.vue';

const route = useRoute();
const router = useRouter();
const auth = useAuthStore();
const app = useAppStore();

const step = ref<'credentials' | 'mfa'>('credentials');
const recoveryMode = ref(false);
const username = ref('');
const password = ref('');
const showPassword = ref(false);
const rememberSession = ref(false);
const mfaChallengeToken = ref('');
const mfaCode = ref('');
const recoveryCode = ref('');
const submitting = ref(false);
const errorMessage = ref<string | null>(null);
const cooldownSeconds = ref(0);
const healthStatus = ref<'online' | 'pending' | 'offline'>('pending');

let cooldownTimer: ReturnType<typeof setInterval> | null = null;
let healthController: AbortController | null = null;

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

function resolvePostLoginTarget(): string {
  const redirect = route.query.redirect;
  if (typeof redirect === 'string' && redirect.startsWith('/') && !redirect.startsWith('//') && !redirect.startsWith('/login')) {
    return redirect;
  }
  return '/';
}

async function finishLogin(res: LoginResult): Promise<void> {
  if (!res.accessToken) {
    errorMessage.value = 'Invalid credentials or expired code.';
    return;
  }
  auth.setSession(res.accessToken);
  auth.setUser(await apiClient.fetchMe());
  await router.replace(resolvePostLoginTarget());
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
  } else if (step.value === 'mfa') {
    step.value = 'credentials';
    mfaChallengeToken.value = '';
  }
}

onMounted(async () => {
  healthController = new AbortController();
  healthStatus.value = (await apiClient.checkHealth(healthController.signal)) ? 'online' : 'offline';
});

onUnmounted(() => {
  clearCooldown();
  healthController?.abort();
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
            {{ step === 'credentials' ? 'Sign In to Console' : 'Two-Factor Verification' }}
          </h2>
          <p class="card-subtitle">
            {{
              step === 'credentials'
                ? 'Authenticate with your workspace credentials.'
                : recoveryMode
                  ? 'Enter a single-use backup recovery code.'
                  : 'Enter the 6-digit code from your authenticator app.'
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

        <form v-if="step === 'credentials'" class="auth-form" @submit.prevent="submitCredentials">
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

        <form v-else class="auth-form" @submit.prevent="submitMfa">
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
            <button type="button" class="btn btn-ghost btn-sm" @click="step = 'credentials'">
              Back to sign in
            </button>
          </div>
        </form>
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
.password-wrap { position: relative; }
.password-input { padding-right: 38px; }
.toggle-pw-btn { position: absolute; right: 4px; top: 50%; transform: translateY(-50%); }
.checkbox-row { display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-body-sm); color: var(--text-secondary); cursor: pointer; }
.otp-field { text-align: center; font-size: var(--text-title-sm); letter-spacing: 0.35em; }
.mfa-links { display: flex; justify-content: space-between; gap: 8px; flex-wrap: wrap; }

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
