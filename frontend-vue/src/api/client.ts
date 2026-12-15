import { isSoloDirectConfirmationToken } from '@/api/governance';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore, type AuthUserProfile } from '@/stores/authStore';

const CREDENTIAL_LOGIN_PATHS = new Set(['/api/v1/auth/login', '/api/v1/auth/login/mfa']);
const IDENTITY_BOOTSTRAP_PATHS = new Set([
  '/api/v1/auth/login',
  '/api/v1/auth/login/mfa',
  '/api/v1/auth/refresh',
  '/api/v1/auth/logout',
  '/api/v1/auth/me',
]);
const PUBLIC_PROBE_PATHS = new Set(['/healthz', '/readyz', '/api/v1/auth/oidc/providers']);

export type ErrorCode =
  | 'INVALID_INPUT' | 'INVALID_CURSOR' | 'UNAUTHORIZED' | 'TOKEN_EXPIRED'
  | 'MFA_REQUIRED' | 'FORBIDDEN' | 'STEP_UP_REQUIRED' | 'HOST_SHELL_DISABLED'
  | 'NOT_FOUND' | 'CONFLICT' | 'TUNNEL_ALREADY_ACTIVE' | 'UNPROCESSABLE_ENTITY'
  | 'RATE_LIMITED' | 'AGENT_UNREACHABLE' | 'UPSTREAM_TIMEOUT' | 'INTERNAL_ERROR';

export interface EnvelopeMeta {
  request_id: string;
  next_cursor?: string | null;
  has_more?: boolean | null;
  limit?: number | null;
}

export interface ApiEnvelope<T> {
  data: T;
  meta: EnvelopeMeta;
}

export interface ApiErrorBody {
  code: ErrorCode | string;
  message: string;
  request_id: string;
  details?: Record<string, unknown> | null;
}

export interface ApiErrorEnvelope {
  error: ApiErrorBody;
}

export type WsTicketScope = 'logs' | 'exec' | 'pty';

export const READINESS_STATUS = {
  READY: 'ready',
  NOT_READY: 'not_ready',
  UNKNOWN: 'unknown',
} as const;

export type ReadinessState = (typeof READINESS_STATUS)[keyof typeof READINESS_STATUS];

export interface ReadinessStatus {
  status: ReadinessState;
  postgres: string;
  tunnel_hub: string;
  stale: boolean;
  checked_at: string | null;
}

export interface RequestOptions extends RequestInit {
  stepUpToken?: string;
  stepUpAction?: string;
  stepUpTargetId?: string;
  stepUpSummary?: string;
  approvalRequestId?: string;
  skipAuth?: boolean;
  skipAuthRefresh?: boolean;
  skipStepUp?: boolean;
}

export interface PublicOidcProviderDto {
  slug: string;
  display_name: string;
  issuer_url: string;
  scopes: string[];
}

export interface LoginResult {
  mfaRequired: boolean;
  mfaChallengeToken?: string;
  accessToken?: string;
  user?: AuthUserProfile;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId: string;
  readonly details?: Record<string, unknown> | null;
  readonly retryAfterSeconds?: number;

  constructor(opts: {
    status: number;
    code: string;
    message: string;
    requestId?: string;
    details?: Record<string, unknown> | null;
    retryAfterSeconds?: number;
  }) {
    super(opts.message);
    this.name = 'ApiError';
    this.status = opts.status;
    this.code = opts.code;
    this.requestId = opts.requestId ?? '';
    this.details = opts.details ?? null;
    this.retryAfterSeconds = opts.retryAfterSeconds;
  }
}

export interface BlobDownloadResult {
  blob: Blob;
  filename: string | null;
  sha256: string | null;
}

export interface ApiClient {
  request<T>(path: string, opts?: RequestOptions): Promise<ApiEnvelope<T>>;
  requestBlob(path: string, opts?: RequestOptions): Promise<BlobDownloadResult>;
  getWsTicket(scope: WsTicketScope, targetId?: string, stepUpToken?: string): Promise<string>;
  login(payload: {
    email: string;
    password: string;
    remember_session?: boolean;
  }): Promise<LoginResult>;
  loginMfa(payload: { mfa_challenge_token: string; code: string }): Promise<LoginResult>;
  refreshAccessToken(): Promise<string | null>;
  fetchMe(): Promise<AuthUserProfile>;
  logout(): Promise<void>;
  verifyStepUp(totpCode: string, action?: string, targetId?: string): Promise<string>;
  stepUp(totpCode: string, action?: string, targetId?: string): Promise<string>;
  listOidcProviders(signal?: AbortSignal): Promise<PublicOidcProviderDto[]>;
  checkHealth(signal?: AbortSignal): Promise<boolean>;
  checkReadiness(signal?: AbortSignal): Promise<ReadinessStatus>;
}

type UnauthorizedHandler = () => void;

let unauthorizedHandler: UnauthorizedHandler | null = null;
let inFlightRefresh: Promise<string | null> | null = null;

export function requireWorkspaceId(overrideId?: string | null): string {
  const id = (overrideId ?? useAuthStore().workspaceId).trim();
  if (!id) {
    throw new ApiError({ status: 400, code: 'INVALID_INPUT', message: 'Active workspace context is required' });
  }
  return id;
}

export function setUnauthorizedHandler(handler: UnauthorizedHandler | null): void {
  unauthorizedHandler = handler;
}

function parseRetryAfter(headerValue: string | null): number | undefined {
  if (!headerValue) return undefined;
  const trimmed = headerValue.trim();
  if (/^\d+$/.test(trimmed)) {
    return Math.max(1, Number.parseInt(trimmed, 10));
  }
  const targetMs = Date.parse(trimmed);
  if (!Number.isNaN(targetMs)) {
    return Math.max(1, Math.ceil((targetMs - Date.now()) / 1000));
  }
  return undefined;
}

async function parseJsonSafe<T>(response: Response): Promise<T | null> {
  const text = await response.text();
  if (!text) return null;
  try {
    return JSON.parse(text) as T;
  } catch {
    return null;
  }
}

function buildError(response: Response, payload: unknown): ApiError {
  const retryAfterSeconds = parseRetryAfter(response.headers.get('Retry-After'));
  if (payload && typeof payload === 'object' && 'error' in payload) {
    const errBody = (payload as ApiErrorEnvelope).error;
    if (errBody) {
      return new ApiError({
        status: response.status,
        code: errBody.code || 'INTERNAL_ERROR',
        message: errBody.message || `Request failed (${response.status})`,
        requestId: errBody.request_id,
        details: errBody.details,
        retryAfterSeconds,
      });
    }
  }
  return new ApiError({
    status: response.status,
    code:
      response.status === 429
        ? 'RATE_LIMITED'
        : response.status === 422
          ? 'UNPROCESSABLE_ENTITY'
          : 'INTERNAL_ERROR',
    message: `Request failed with status ${response.status}`,
    retryAfterSeconds,
  });
}

function shouldAttemptTokenRefresh(path: string, apiErr: ApiError): boolean {
  if (
    path.includes('/api/v1/auth/login') ||
    path.includes('/api/v1/auth/refresh') ||
    path.includes('/api/v1/auth/logout') ||
    path.includes('/healthz') ||
    path.includes('/readyz')
  ) {
    return false;
  }
  if (
    path.includes('/api/v1/auth/step-up') ||
    path.includes('/api/v1/auth/totp/')
  ) {
    return apiErr.code === 'TOKEN_EXPIRED';
  }
  return apiErr.code === 'TOKEN_EXPIRED' || apiErr.code === 'UNAUTHORIZED';
}

async function refreshAccessTokenSingleFlight(): Promise<string | null> {
  if (inFlightRefresh) {
    return inFlightRefresh;
  }

  inFlightRefresh = (async () => {
    const auth = useAuthStore();
    try {
      const wsId = auth.workspaceId.trim();
      const headers: Record<string, string> = {
        'X-CSRF-Protection': '1',
      };
      if (wsId) {
        headers['X-Workspace-Id'] = wsId;
      }
      const response = await fetch('/api/v1/auth/refresh', {
        method: 'POST',
        credentials: 'include',
        headers,
      });
      if (!response.ok) {
        return null;
      }
      const envelope = await parseJsonSafe<
        ApiEnvelope<{ access_token?: string; token?: string }>
      >(response);
      const token = envelope?.data?.access_token ?? envelope?.data?.token ?? null;
      if (token) {
        auth.setAccessToken(token);
      }
      return token;
    } catch {
      return null;
    } finally {
      inFlightRefresh = null;
    }
  })();

  return inFlightRefresh;
}

async function executeRequest<T>(
  path: string,
  opts: RequestOptions = {},
  retriedRefresh = false,
  retriedStepUp = false,
): Promise<{ envelope: ApiEnvelope<T>; headers: Headers }> {
  const auth = useAuthStore();
  const headers = new Headers(opts.headers);
  const pathname = path.split('?')[0];

  if (CREDENTIAL_LOGIN_PATHS.has(pathname) || opts.skipAuth) {
    headers.delete('X-Workspace-Id');
  } else if (IDENTITY_BOOTSTRAP_PATHS.has(pathname)) {
    const resolvedWs = headers.get('X-Workspace-Id')?.trim() || auth.workspaceId.trim();
    if (resolvedWs) {
      headers.set('X-Workspace-Id', resolvedWs);
    } else {
      headers.delete('X-Workspace-Id');
    }
  } else if (!PUBLIC_PROBE_PATHS.has(pathname)) {
    const resolvedWs = requireWorkspaceId(headers.get('X-Workspace-Id')?.trim() || auth.workspaceId);
    headers.set('X-Workspace-Id', resolvedWs);
  }
  if (!opts.skipAuth && auth.accessToken && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${auth.accessToken}`);
  }
  if (isSoloDirectConfirmationToken(headers.get('X-Step-Up-Token'))) {
    headers.delete('X-Step-Up-Token');
  }
  if (
    opts.stepUpToken &&
    !isSoloDirectConfirmationToken(opts.stepUpToken) &&
    !headers.has('X-Step-Up-Token')
  ) {
    headers.set('X-Step-Up-Token', opts.stepUpToken);
  }
  if (opts.approvalRequestId?.trim() && !headers.has('X-Approval-Request-Id')) {
    headers.set('X-Approval-Request-Id', opts.approvalRequestId.trim());
  }
  if (opts.body && typeof opts.body === 'string' && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const {
    stepUpToken: _su,
    stepUpAction: _sa,
    stepUpTargetId: _st,
    stepUpSummary: _ss,
    approvalRequestId: _ar,
    skipAuth,
    skipAuthRefresh,
    skipStepUp,
    ...fetchInit
  } = opts;
  const response = await fetch(path, { credentials: 'same-origin', ...fetchInit, headers });

  if (response.ok) {
    const envelope = await parseJsonSafe<ApiEnvelope<T>>(response);
    return {
      envelope: envelope ?? ({ data: undefined as T, meta: { request_id: '' } }),
      headers: response.headers,
    };
  }

  const errPayload = await parseJsonSafe<unknown>(response);
  const apiErr = buildError(response, errPayload);

  if (
    response.status === 401 &&
    !retriedRefresh &&
    !skipAuth &&
    !skipAuthRefresh &&
    shouldAttemptTokenRefresh(path, apiErr)
  ) {
    const newToken = await refreshAccessTokenSingleFlight();
    if (newToken) {
      const nextHeaders = new Headers(opts.headers);
      nextHeaders.set('Authorization', `Bearer ${newToken}`);
      return executeRequest<T>(path, { ...opts, headers: nextHeaders }, true, retriedStepUp);
    }
    auth.clearSession();
    unauthorizedHandler?.();
    throw apiErr;
  }

  if (
    response.status === 403 &&
    apiErr.code === 'STEP_UP_REQUIRED' &&
    !retriedStepUp &&
    !skipAuth &&
    !skipStepUp
  ) {
    const appStore = useAppStore();
    const action =
      opts.stepUpAction ??
      (typeof apiErr.details?.action === 'string' ? apiErr.details.action : undefined);
    const targetId =
      opts.stepUpTargetId ??
      (typeof apiErr.details?.resource_id === 'string' ? apiErr.details.resource_id : undefined);
    const actionSummary =
      opts.stepUpSummary ??
      (typeof apiErr.details?.action === 'string'
        ? apiErr.details.action.replaceAll('_', ' ')
        : apiErr.message);

    const stepUpToken = await appStore.requestStepUp({
      actionSummary,
      resourceId: targetId,
      action,
      targetId,
      forceTotp: true,
    });
    if (!stepUpToken) {
      throw apiErr;
    }

    return executeRequest<T>(path, { ...opts, stepUpToken }, retriedRefresh, true);
  }

  throw apiErr;
}

function parseContentDispositionFilename(raw: string | null): string | null {
  if (!raw) return null;
  const quoted = raw.match(/filename="([^"]+)"/i);
  if (quoted?.[1]) return quoted[1];
  const bare = raw.match(/filename=([^;\s]+)/i);
  return bare?.[1] ?? null;
}

async function executeBlobRequest(
  path: string,
  opts: RequestOptions = {},
  retriedRefresh = false,
): Promise<BlobDownloadResult> {
  const auth = useAuthStore();
  const headers = new Headers(opts.headers);
  const resolvedWs = requireWorkspaceId(headers.get('X-Workspace-Id')?.trim() || auth.workspaceId);
  headers.set('X-Workspace-Id', resolvedWs);
  if (!opts.skipAuth && auth.accessToken && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${auth.accessToken}`);
  }
  if (isSoloDirectConfirmationToken(headers.get('X-Step-Up-Token'))) {
    headers.delete('X-Step-Up-Token');
  }

  const {
    stepUpToken: _su,
    stepUpAction: _sa,
    stepUpTargetId: _st,
    stepUpSummary: _ss,
    approvalRequestId: _ar,
    skipAuth,
    skipAuthRefresh,
    skipStepUp: _skipStepUp,
    ...fetchInit
  } = opts;
  const response = await fetch(path, { credentials: 'same-origin', ...fetchInit, headers });

  if (response.ok) {
    const blob = await response.blob();
    return {
      blob,
      filename: parseContentDispositionFilename(response.headers.get('Content-Disposition')),
      sha256: response.headers.get('X-File-Sha256'),
    };
  }

  const errPayload = await parseJsonSafe<unknown>(response);
  const apiErr = buildError(response, errPayload);

  if (
    response.status === 401 &&
    !retriedRefresh &&
    !skipAuth &&
    !skipAuthRefresh &&
    shouldAttemptTokenRefresh(path, apiErr)
  ) {
    const newToken = await refreshAccessTokenSingleFlight();
    if (newToken) {
      const nextHeaders = new Headers(opts.headers);
      nextHeaders.set('Authorization', `Bearer ${newToken}`);
      return executeBlobRequest(path, { ...opts, headers: nextHeaders }, true);
    }
    auth.clearSession();
    unauthorizedHandler?.();
  }

  throw apiErr;
}

export const apiClient: ApiClient = {
  async request<T>(path: string, opts?: RequestOptions): Promise<ApiEnvelope<T>> {
    const { envelope } = await executeRequest<T>(path, opts);
    return envelope;
  },

  async requestBlob(path: string, opts?: RequestOptions): Promise<BlobDownloadResult> {
    return executeBlobRequest(path, opts);
  },

  async getWsTicket(
    scope: WsTicketScope,
    targetId?: string,
    stepUpToken?: string,
  ): Promise<string> {
    const cleanTarget = targetId?.trim();
    const payload: { scope: WsTicketScope; target_id?: string } = { scope };
    if (cleanTarget) payload.target_id = cleanTarget;
    const stepUpAction = scope === 'pty' ? 'host.pty' : scope === 'exec' ? 'workload.exec' : undefined;
    const res = await this.request<{ ticket?: string; ws_ticket?: string }>(
      '/api/v1/auth/ws-ticket',
      {
        method: 'POST',
        body: JSON.stringify(payload),
        stepUpToken,
        stepUpAction,
        stepUpTargetId: cleanTarget,
        stepUpSummary: cleanTarget
          ? `${scope === 'pty' ? 'Open Host PTY' : 'Workload Exec'} (${cleanTarget})`
          : undefined,
      },
    );
    const ticket = res.data?.ticket ?? res.data?.ws_ticket;
    if (!ticket) {
      throw new ApiError({
        status: 500,
        code: 'INTERNAL_ERROR',
        message: 'Server returned an empty WebSocket ticket.',
        requestId: res.meta.request_id,
      });
    }
    return ticket;
  },

  async login(payload: {
    email: string;
    password: string;
    remember_session?: boolean;
  }): Promise<LoginResult> {
    try {
      const { envelope } = await executeRequest<{
        access_token?: string;
        token?: string;
        mfa_required?: boolean;
        mfa_challenge_token?: string;
        user?: AuthUserProfile;
      }>('/api/v1/auth/login', {
        method: 'POST',
        body: JSON.stringify(payload),
        skipAuthRefresh: true,
        skipStepUp: true,
      });

      if (envelope.data?.mfa_required && envelope.data?.mfa_challenge_token) {
        return {
          mfaRequired: true,
          mfaChallengeToken: envelope.data.mfa_challenge_token,
        };
      }

      return {
        mfaRequired: false,
        accessToken: envelope.data?.access_token ?? envelope.data?.token,
        user: envelope.data?.user,
      };
    } catch (err) {
      if (err instanceof ApiError && err.code === 'MFA_REQUIRED') {
        const challenge =
          typeof err.details?.mfa_challenge_token === 'string'
            ? err.details.mfa_challenge_token
            : '';
        return {
          mfaRequired: true,
          mfaChallengeToken: challenge,
        };
      }
      throw err;
    }
  },

  async loginMfa(payload: {
    mfa_challenge_token: string;
    code: string;
  }): Promise<LoginResult> {
    const { envelope } = await executeRequest<{
      access_token?: string;
      token?: string;
      user?: AuthUserProfile;
    }>('/api/v1/auth/login/mfa', {
      method: 'POST',
      body: JSON.stringify(payload),
      skipAuthRefresh: true,
      skipStepUp: true,
    });
    return {
      mfaRequired: false,
      accessToken: envelope.data?.access_token ?? envelope.data?.token,
      user: envelope.data?.user,
    };
  },

  async refreshAccessToken(): Promise<string | null> {
    return refreshAccessTokenSingleFlight();
  },

  async fetchMe(): Promise<AuthUserProfile> {
    const res = await this.request<AuthUserProfile>('/api/v1/auth/me', {
      method: 'GET',
    });
    return res.data;
  },

  async logout(): Promise<void> {
    await this.request<unknown>('/api/v1/auth/logout', {
      method: 'POST',
      credentials: 'include',
      headers: {
        'X-CSRF-Protection': '1',
      },
      skipAuthRefresh: true,
      skipStepUp: true,
    });
  },

  async verifyStepUp(totpCode: string, action?: string, targetId?: string): Promise<string> {
    const payload: { totp_code: string; action?: string; target_id?: string } = { totp_code: totpCode };
    if (action?.trim()) payload.action = action.trim();
    if (targetId?.trim()) payload.target_id = targetId.trim();
    const { envelope, headers } = await executeRequest<{ step_up_token?: string; x_step_up_token?: string; token?: string }>(
      '/api/v1/auth/step-up',
      { method: 'POST', body: JSON.stringify(payload), skipStepUp: true },
    );
    const token = headers.get('X-Step-Up-Token') ?? envelope.data?.step_up_token ?? envelope.data?.x_step_up_token ?? envelope.data?.token;
    if (!token) {
      throw new ApiError({ status: 500, code: 'INTERNAL_ERROR', message: 'Step-up token missing from server response.', requestId: envelope.meta.request_id });
    }
    return token;
  },

  async stepUp(totpCode: string, action?: string, targetId?: string): Promise<string> {
    return this.verifyStepUp(totpCode, action, targetId);
  },

  async listOidcProviders(signal?: AbortSignal): Promise<PublicOidcProviderDto[]> {
    return listOidcProviders(signal);
  },

  async checkHealth(signal?: AbortSignal): Promise<boolean> {
    try {
      const response = await fetch('/healthz', { method: 'GET', signal });
      return response.ok;
    } catch {
      return false;
    }
  },

  async checkReadiness(signal?: AbortSignal): Promise<ReadinessStatus> {
    const fallback: ReadinessStatus = {
      status: READINESS_STATUS.UNKNOWN,
      postgres: READINESS_STATUS.UNKNOWN,
      tunnel_hub: READINESS_STATUS.UNKNOWN,
      stale: false,
      checked_at: null,
    };
    try {
      const response = await fetch('/readyz', { method: 'GET', signal });
      const payload = (await response.json().catch(() => null)) as {
        status?: string;
        checks?: { postgres?: string; tunnel_hub?: string };
        stale?: boolean;
        checked_at?: string | null;
      } | null;
      if (!payload || typeof payload !== 'object') return fallback;
      const status: ReadinessState =
        payload.status === READINESS_STATUS.READY || payload.status === READINESS_STATUS.NOT_READY
          ? payload.status
          : response.ok
            ? READINESS_STATUS.READY
            : READINESS_STATUS.NOT_READY;
      return {
        status,
        postgres: payload.checks?.postgres ?? READINESS_STATUS.UNKNOWN,
        tunnel_hub: payload.checks?.tunnel_hub ?? READINESS_STATUS.UNKNOWN,
        stale: Boolean(payload.stale),
        checked_at: payload.checked_at ?? null,
      };
    } catch {
      return fallback;
    }
  },
};

export async function listOidcProviders(
  signal?: AbortSignal,
): Promise<PublicOidcProviderDto[]> {
  const envelope = await apiClient.request<PublicOidcProviderDto[]>(
    '/api/v1/auth/oidc/providers',
    {
      method: 'GET',
      signal,
      skipAuth: true,
      skipAuthRefresh: true,
      skipStepUp: true,
    },
  );
  return Array.isArray(envelope.data) ? envelope.data : [];
}
