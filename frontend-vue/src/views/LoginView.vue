<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import {
  apiClient,
  ApiError,
  type LoginResult,
  type PublicOidcProviderDto,
  type ReadinessStatus,
} from '@/api/client';
import type { TotpEnrollResponse, TotpVerifyResponse } from '@/api/settings';
import { isSafeRedirect } from '@/router';
import { useAuthStore } from '@/stores/authStore';
import { useAppStore } from '@/stores/appStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import TotpQrCode from '@/components/common/TotpQrCode.vue';
import StatusDot, { type StatusVariant } from '@/components/common/StatusDot.vue';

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
const submitting = ref(false);
const errorMessage = ref<string | null>(null);
const cooldownSeconds = ref(0);
const healthStatus = ref<'online' | 'pending' | 'offline'>('pending');
const readiness = ref<ReadinessStatus>({
  status: 'unknown',
  postgres: 'polling',
  tunnel_hub: 'polling',
  stale: false,
  checked_at: null,
});

let cooldownTimer: ReturnType<typeof setInterval> | null = null;
let probeController: AbortController | null = null;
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
  () =>
    submitting.value ||
    cooldownSeconds.value > 0 ||
    enrollCode.value.replace(/\D/g, '').length !== 6,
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
  enrollLoading.value = false;
}

function probeVariant(status: string): StatusVariant {
  const normalized = status.trim().toLowerCase();
  if (normalized === 'ok' || normalized === 'ready' || normalized === 'online') {
    return 'online';
  }
  if (normalized === 'error' || normalized === 'not_ready' || normalized === 'offline') {
    return 'offline';
  }
  if (normalized === 'polling' || normalized === 'degraded' || normalized === 'pending') {
    return 'warning';
  }
  return 'neutral';
}

function downloadOidcRecoveryCodes(): void {
  if (!enrollData.value || enrollData.value.recovery_codes.length === 0 || typeof document === 'undefined') return;
  const lines = [
    'k8sagents-rust Single-Use 2FA Recovery Codes',
    '',
    ...enrollData.value.recovery_codes,
    '',
  ];
  const blob = new Blob([lines.join('\n')], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = 'k8sagents-recovery-codes.txt';
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}

function backToCredentials(): void {
  enrollController?.abort();
  enrollController = null;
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
  await auth.fetchPermissions();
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
  const controller = new AbortController();
  enrollController = controller;
  enrollLoading.value = true;
  errorMessage.value = null;
  try {
    const res = await apiClient.request<TotpEnrollResponse>('/api/v1/auth/totp/enroll', {
      method: 'POST',
      headers: { Authorization: `Bearer ${oidcEnrollToken.value}` },
      signal: controller.signal,
      skipAuth: true,
      skipAuthRefresh: true,
      skipStepUp: true,
    });
    if (controller.signal.aborted || enrollController !== controller) return;
    enrollData.value = res.data;
  } catch (err) {
    if (controller.signal.aborted || (err as { name?: string }).name === 'AbortError') return;
    if (err instanceof ApiError && (err.status === 401 || err.status === 400)) {
      errorMessage.value = 'Enrollment session expired or invalid. Please sign in again.';
    } else {
      handleAuthFailure(err);
    }
  } finally {
    if (enrollController === controller) {
      enrollController = null;
      enrollLoading.value = false;
    }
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
  probeController = new AbortController();
  const [healthy, ready, providers] = await Promise.all([
    apiClient.checkHealth(probeController.signal),
    apiClient.checkReadiness(probeController.signal),
    apiClient.listOidcProviders(probeController.signal).catch(() => []),
  ]);
  if (probeController.signal.aborted) return;
  healthStatus.value = healthy ? 'online' : 'offline';
  readiness.value = ready;
  oidcProviders.value = providers;
});

onUnmounted(() => {
  clearCooldown();
  probeController?.abort();
  enrollController?.abort();
  enrollController = null;
  wipeEnrollSecrets();
});
</script>

<template>
  <div
    class="login-split-root grid min-h-dvh grid-rows-[auto_1fr] bg-[var(--bg-canvas)] lg:grid-cols-[52%_48%] lg:grid-rows-1"
    @keydown.esc="handleEscape"
  >
    <aside
      class="login-showcase-panel flex min-w-0 flex-col justify-between gap-4 border-b border-[var(--color-border-subtle)] px-5 py-5 lg:gap-8 lg:border-b-0 lg:border-r lg:px-12 lg:py-9"
      aria-label="Control plane posture and live health"
    >
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div class="inline-flex items-center gap-3 text-sm text-[var(--text-primary)]">
          <span
            class="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-[var(--border-brand-badge)] bg-[var(--bg-brand-badge)] text-[var(--color-primary)] shadow-[var(--shadow-nav-active)]"
            aria-hidden="true"
          >
            <BaseIcon name="shield" :size="15" />
          </span>
          <span class="font-mono font-semibold tracking-tight">k8sagents-rust</span>
        </div>

        <div class="inline-flex items-center gap-2">
          <div
            class="inline-flex h-7 items-center rounded-full border border-[var(--color-border-subtle)] bg-[var(--bg-card-translucent)] px-3 backdrop-blur-sm"
          >
            <StatusDot
              :status="healthStatus"
              :variant="probeVariant(healthStatus)"
              :label="healthLabel"
            />
          </div>
          <button
            type="button"
            class="btn btn-ghost icon-btn rounded-lg"
            :aria-label="app.theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'"
            @click="app.toggleTheme()"
          >
            <BaseIcon :name="app.theme === 'dark' ? 'sun' : 'moon'" :size="15" />
          </button>
        </div>
      </div>

      <div class="hidden max-w-[520px] flex-col gap-7 lg:flex">
        <div class="flex flex-col gap-3">
          <div
            class="inline-flex items-center gap-2 font-mono text-[11px] font-semibold uppercase tracking-[0.08em] text-[var(--color-primary)]"
          >
            <span class="status-dot-6px bg-[var(--color-primary)]" aria-hidden="true" />
            <span>Infrastructure Control Plane</span>
          </div>
          <h1
            class="text-[clamp(28px,3vw,38px)] font-bold leading-[1.08] tracking-[-0.035em] text-[var(--text-primary)]"
          >
            Zero-SSH Infrastructure Control Plane
          </h1>
          <p class="text-sm leading-relaxed text-[var(--text-secondary)]">
            Direct outbound WSS telemetry, cluster orchestration, and encrypted disaster recovery across Linux, Docker, and Kubernetes.
          </p>
        </div>

        <section
          class="border-y border-[var(--color-border-subtle)]"
          aria-label="Live Control Plane Probes"
        >
          <header
            class="flex items-center justify-between border-b border-[var(--color-border-row)] py-2.5"
          >
            <span class="font-mono text-[11px] font-semibold uppercase tracking-[0.06em] text-[var(--text-muted)]">
              Live Subsystem Posture
            </span>
            <span class="font-mono text-[11px] tabular-nums text-[var(--text-muted)]">
              /healthz · /readyz
            </span>
          </header>

          <dl class="m-0 divide-y divide-[var(--color-border-row)]">
            <div
              class="probe-row flex items-center justify-between gap-3 py-2.5 text-xs"
              :class="{ 'is-probe-online': probeVariant(healthStatus) === 'online' }"
            >
              <dt class="font-mono text-[var(--text-secondary)]">control-plane</dt>
              <dd class="m-0 font-mono">
                <StatusDot
                  :status="healthStatus"
                  :variant="probeVariant(healthStatus)"
                  :label="healthStatus === 'online' ? 'ok' : healthStatus === 'offline' ? 'unreachable' : 'probing'"
                />
              </dd>
            </div>
            <div
              class="probe-row flex items-center justify-between gap-3 py-2.5 text-xs"
              :class="{ 'is-probe-online': probeVariant(readiness.postgres) === 'online' }"
            >
              <dt class="font-mono text-[var(--text-secondary)]">postgres</dt>
              <dd class="m-0 font-mono">
                <StatusDot
                  :status="readiness.postgres"
                  :variant="probeVariant(readiness.postgres)"
                  :label="readiness.postgres"
                />
              </dd>
            </div>
            <div
              class="probe-row flex items-center justify-between gap-3 py-2.5 text-xs"
              :class="{ 'is-probe-online': probeVariant(readiness.tunnel_hub) === 'online' }"
            >
              <dt class="font-mono text-[var(--text-secondary)]">tunnel_hub</dt>
              <dd class="m-0 font-mono">
                <StatusDot
                  :status="readiness.tunnel_hub"
                  :variant="probeVariant(readiness.tunnel_hub)"
                  :label="readiness.tunnel_hub"
                />
              </dd>
            </div>
          </dl>
        </section>

        <div
          class="grid grid-cols-2 gap-x-6 gap-y-2.5 text-xs font-medium text-[var(--text-secondary)]"
          aria-label="Control Plane Capabilities"
        >
          <div class="capability-badge flex items-center gap-2.5">
            <span class="cap-icon cap-sky" aria-hidden="true">
              <BaseIcon name="terminal" :size="14" class="shrink-0" />
            </span>
            <span class="font-mono text-[var(--text-primary)]">Zero-SSH WSS</span>
          </div>
          <div class="capability-badge flex items-center gap-2.5">
            <span class="cap-icon cap-emerald" aria-hidden="true">
              <BaseIcon name="database" :size="14" class="shrink-0" />
            </span>
            <span class="font-mono text-[var(--text-primary)]">PG16 FORCE-RLS</span>
          </div>
          <div class="capability-badge flex items-center gap-2.5">
            <span class="cap-icon cap-amber" aria-hidden="true">
              <BaseIcon name="cpu" :size="14" class="shrink-0" />
            </span>
            <span class="font-mono text-[var(--text-primary)]">Pure-Rust Zero-C</span>
          </div>
          <div class="capability-badge flex items-center gap-2.5">
            <span class="cap-icon cap-teal" aria-hidden="true">
              <BaseIcon name="wrench" :size="14" class="shrink-0" />
            </span>
            <span class="font-mono text-[var(--text-primary)]">K8s Node Rescue</span>
          </div>
        </div>
      </div>

      <footer class="hidden flex-wrap items-center gap-2 font-mono text-xs text-[var(--text-muted)] lg:flex">
        <span>TLS 1.3</span>
        <span aria-hidden="true">·</span>
        <span>PG16 RLS</span>
        <span aria-hidden="true">·</span>
        <span>Pure-Rust Zero-C</span>
      </footer>
    </aside>

    <div class="flex items-center justify-center bg-[var(--surface-0)] p-6 sm:p-10">
      <main
        class="card flex w-full max-w-[432px] flex-col gap-6 rounded-xl border border-[var(--color-border-subtle)] bg-[var(--surface-1)] p-7 shadow-[var(--shadow-card-specular)] sm:p-9"
      >
        <header>
          <span class="font-mono text-[11px] font-semibold uppercase tracking-[0.07em] text-[var(--text-muted)]">
            Operator Console
          </span>
          <h2 class="mt-1 text-xl font-semibold tracking-tight text-[var(--text-primary)]">
            {{
              step === 'credentials'
                ? 'Sign In to Console'
                : step === 'mfa'
                  ? 'Two-Factor Verification'
                  : 'Enroll Two-Factor Authentication'
            }}
          </h2>
          <p v-if="step !== 'credentials'" class="mt-1 text-[13px] text-[var(--text-secondary)]">
            {{
              step === 'mfa'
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
          class="alert-banner"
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
          <form class="flex flex-col gap-4" @submit.prevent="submitCredentials">
            <div class="field-group">
              <label for="username" class="field-label">Email / Username</label>
              <div class="relative flex items-center">
                <BaseIcon
                  name="user"
                  :size="15"
                  class="pointer-events-none absolute left-3 text-[var(--text-muted)]"
                />
                <input
                  id="username"
                  v-model="username"
                  type="text"
                  autocomplete="username"
                  class="input pl-9"
                  placeholder="admin@infrastructure.local"
                  :aria-invalid="Boolean(errorMessage)"
                  :aria-describedby="errorMessage ? 'login-error-alert' : undefined"
                  :disabled="submitting"
                />
              </div>
            </div>

            <div class="field-group">
              <label for="password" class="field-label">Password</label>
              <div class="relative flex items-center">
                <BaseIcon
                  name="lock"
                  :size="15"
                  class="pointer-events-none absolute left-3 text-[var(--text-muted)]"
                />
                <input
                  id="password"
                  v-model="password"
                  :type="showPassword ? 'text' : 'password'"
                  autocomplete="current-password"
                  class="input pl-9 pr-9 max-md:pr-12"
                  :aria-invalid="Boolean(errorMessage)"
                  :aria-describedby="errorMessage ? 'login-error-alert' : undefined"
                  :disabled="submitting"
                />
                <button
                  type="button"
                  class="btn btn-ghost icon-btn absolute right-1 rounded-md"
                  :aria-label="showPassword ? 'Hide password' : 'Show password'"
                  :aria-pressed="showPassword"
                  @click="showPassword = !showPassword"
                >
                  <BaseIcon :name="showPassword ? 'eye-off' : 'eye'" :size="15" />
                </button>
              </div>
            </div>

            <label
              for="remember-session"
              class="inline-flex min-h-6 max-md:min-h-11 cursor-pointer items-center gap-2 text-[13px] text-[var(--text-secondary)]"
            >
              <input id="remember-session" v-model="rememberSession" type="checkbox" class="h-3.5 w-3.5 accent-[var(--color-primary)]" />
              <span>Remember session</span>
            </label>

            <button type="submit" class="btn btn-primary btn-lg btn-full" :disabled="isStep1Disabled">
              <span v-if="submitting" class="spinner" aria-hidden="true" />
              <span>{{ submitting ? 'Authenticating...' : 'Sign In to Console' }}</span>
            </button>
          </form>

          <div v-if="oidcProviders.length > 0" class="mt-1 flex flex-col gap-3">
            <div class="sso-divider flex items-center gap-3 text-xs text-[var(--text-muted)]" role="separator">
              <span class="h-px flex-1 bg-[var(--color-border-subtle)]" aria-hidden="true" />
              <span>Or continue with SSO</span>
              <span class="h-px flex-1 bg-[var(--color-border-subtle)]" aria-hidden="true" />
            </div>
            <div class="flex flex-col gap-2">
              <a
                v-for="p in oidcProviders"
                :key="p.slug"
                :href="buildOidcStartHref(p.slug)"
                class="btn btn-secondary btn-lg btn-full"
                data-testid="oidc-sso-btn"
              >
                <BaseIcon name="key-round" :size="16" />
                <span>Continue with {{ p.display_name }}</span>
              </a>
            </div>
          </div>
        </template>

        <form v-else-if="step === 'mfa'" class="flex flex-col gap-4" @submit.prevent="submitMfa">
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
              class="input h-10 max-md:h-11 max-md:min-h-11 text-center font-mono text-base tracking-[0.35em]"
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

          <div class="flex flex-wrap items-center justify-between gap-2 pt-1">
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

        <div v-else class="flex flex-col gap-4">
          <div
            v-if="enrollLoading"
            class="flex items-center gap-3 py-4 text-[13px] text-[var(--text-secondary)]"
          >
            <span class="spinner" aria-hidden="true" />
            <span>Generating encrypted TOTP secret...</span>
          </div>

          <template v-else-if="enrollData">
            <div
              v-if="enrollConfirmed"
              class="rounded-md border border-[var(--color-status-online)]/30 bg-[var(--color-status-online-bg)] px-3 py-3 text-[13px] text-[var(--color-status-online)]"
              role="status"
            >
              Two-factor authentication is now enabled. Save your recovery codes, then complete SSO sign-in below.
            </div>

            <div
              v-if="!enrollConfirmed && enrollData.secret_base32"
              class="flex flex-col items-center gap-3 rounded-lg border border-[var(--color-border-subtle)] bg-[var(--surface-2)] p-4"
            >
              <div class="inline-flex rounded-md border border-[var(--qr-frame-border)] bg-[var(--qr-surface)] p-3">
                <TotpQrCode
                  v-if="enrollData.otpauth_uri"
                  :uri="enrollData.otpauth_uri"
                  :size="184"
                />
              </div>
              <p class="m-0 text-center text-xs text-[var(--text-secondary)]">
                Scan with your authenticator app (1Password, Bitwarden, Authy, or Google Authenticator).
              </p>
              <details class="w-full border-t border-[var(--color-border-subtle)] pt-2.5" data-testid="login-totp-manual-disclosure">
                <summary class="cursor-pointer select-none text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]">
                  Can't scan QR? Show manual setup key
                </summary>
                <div class="mt-2.5 flex flex-col gap-2.5">
                  <div class="flex flex-col gap-1">
                    <div class="flex items-center justify-between gap-2">
                      <span class="field-label">Manual Secret (Base32)</span>
                      <CopyButton :value="enrollData.secret_base32" size="xs" aria-label="Copy Base32 secret" />
                    </div>
                    <code class="break-all font-mono text-xs text-[var(--text-primary)]">
                      {{ enrollData.secret_base32 }}
                    </code>
                  </div>
                  <div class="flex flex-col gap-1">
                    <div class="flex items-center justify-between gap-2">
                      <span class="field-label">otpauth:// URI</span>
                      <CopyButton
                        v-if="enrollData.otpauth_uri"
                        :value="enrollData.otpauth_uri"
                        size="xs"
                        aria-label="Copy otpauth URI"
                      />
                    </div>
                    <code class="break-all font-mono text-[11px] text-[var(--text-secondary)]">
                      {{ enrollData.otpauth_uri }}
                    </code>
                  </div>
                </div>
              </details>
            </div>

            <div
              v-if="enrollData.recovery_codes.length > 0"
              class="flex flex-col gap-3 rounded-lg border border-[var(--color-border-subtle)] bg-[var(--surface-2)] p-3"
            >
              <div class="flex flex-wrap items-center justify-between gap-2">
                <span class="field-label">Recovery Codes (shown once)</span>
                <div class="flex items-center gap-2">
                  <button
                    type="button"
                    class="btn btn-secondary btn-xs"
                    data-testid="login-download-codes-btn"
                    @click="downloadOidcRecoveryCodes"
                  >
                    <BaseIcon name="download" :size="13" />
                    <span>Download .txt</span>
                  </button>
                  <CopyButton
                    :value="enrollData.recovery_codes.join('\n')"
                    label="Copy All"
                    size="xs"
                    aria-label="Copy all recovery codes"
                  />
                </div>
              </div>
              <div class="grid grid-cols-2 gap-2 font-mono">
                <span
                  v-for="code in enrollData.recovery_codes"
                  :key="code"
                  class="rounded border border-[var(--color-border-subtle)] bg-[var(--bg-card)] px-2 py-1 text-center text-xs text-[var(--text-primary)]"
                >
                  {{ code }}
                </span>
              </div>
            </div>

            <form
              v-if="!enrollConfirmed"
              class="flex flex-col gap-3"
              @submit.prevent="submitOidcTotpVerify"
            >
              <div class="field-group">
                <label for="enroll-totp-code" class="field-label">
                  Enter 6-Digit Code to Activate
                </label>
                <input
                  id="enroll-totp-code"
                  v-model="enrollCode"
                  type="text"
                  inputmode="numeric"
                  maxlength="6"
                  autocomplete="one-time-code"
                  placeholder="000000"
                  class="input h-10 max-md:h-11 max-md:min-h-11 text-center font-mono text-base tracking-[0.35em]"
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

            <div v-else class="flex flex-col gap-2">
              <a
                v-for="p in oidcProviders"
                :key="p.slug"
                :href="buildOidcStartHref(p.slug)"
                class="btn btn-primary btn-lg btn-full"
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

          <div v-else class="flex flex-wrap items-center justify-between gap-2 pt-1">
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
.login-showcase-panel {
  background-color: var(--surface-1);
  background-image:
    var(--bg-hero-glow),
    linear-gradient(to right, var(--color-border-row) 1px, transparent 1px),
    linear-gradient(to bottom, var(--color-border-row) 1px, transparent 1px);
  background-size: 100% 100%, 48px 48px, 48px 48px;
}

.cap-icon {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 26px;
  height: 26px;
  flex-shrink: 0;
  border-radius: var(--rounded-sm);
  border: 1px solid transparent;
}
.cap-sky { background-color: var(--bg-pill-sky); border-color: var(--border-pill-sky); color: var(--fg-pill-sky); }
.cap-emerald { background-color: var(--bg-pill-emerald); border-color: var(--border-pill-emerald); color: var(--fg-pill-emerald); }
.cap-amber { background-color: var(--bg-pill-amber); border-color: var(--border-pill-amber); color: var(--fg-pill-amber); }
.cap-teal { background-color: var(--bg-pill-teal); border-color: var(--border-pill-teal); color: var(--fg-pill-teal); }

.is-probe-online :deep(.dot-success) {
  box-shadow: 0 0 0 0 var(--color-status-online-bg);
  animation: probe-pulse 2.4s ease-out infinite;
}

@keyframes probe-pulse {
  0% {
    box-shadow: 0 0 0 0 var(--color-status-online-bg);
  }
  70% {
    box-shadow: 0 0 0 6px transparent;
  }
  100% {
    box-shadow: 0 0 0 0 transparent;
  }
}

@media (prefers-reduced-motion: reduce) {
  .is-probe-online :deep(.dot-success) {
    animation: none;
  }
}
</style>
