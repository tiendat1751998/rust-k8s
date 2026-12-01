import { apiClient, type ApiEnvelope } from '@/api/client';

export interface ContainerRegistryDto {
  id: string;
  workspace_id: string;
  name: string;
  server_address: string;
  username: string | null;
  has_credentials: boolean;
  credentials_key_version: number;
  tls_verify: boolean;
  created_at: string;
  updated_at: string;
}

export interface ListRegistriesFilter {
  cursor?: string;
  limit?: number;
}

export interface CreateRegistryRequest {
  name: string;
  server_address: string;
  username?: string | null;
  secret?: string | null;
  tls_verify: boolean;
}

export interface UpdateRegistryRequest {
  name?: string;
  server_address?: string;
  username?: string;
  secret?: string;
  clear_credentials?: boolean;
  tls_verify?: boolean;
}

// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_REGEX = /[\x00-\x1f\x7f]/;

export function validateRegistryName(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 128 || CONTROL_CHAR_REGEX.test(trimmed)) {
    return 'Registry name must be 1–128 printable characters.';
  }
  return null;
}

export function validateRegistryServerAddress(raw: string, tlsVerify: boolean): string | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 255 || CONTROL_CHAR_REGEX.test(trimmed) || /\s/.test(trimmed)) {
    return 'Server address must be 1–255 characters without whitespace or control characters.';
  }

  let normalizedUrl: string;
  if (trimmed.includes('://')) {
    const lower = trimmed.toLowerCase();
    if (lower.startsWith('http://')) {
      if (tlsVerify) {
        return 'http:// registry server address requires tls_verify=false.';
      }
      normalizedUrl = trimmed;
    } else if (lower.startsWith('https://')) {
      normalizedUrl = trimmed;
    } else {
      return 'Registry server address scheme must be https:// (or http:// when TLS verification is disabled).';
    }
  } else {
    if (trimmed.includes('@') || trimmed.includes('/') || trimmed.includes('?') || trimmed.includes('#')) {
      return 'Bare registry server address must be host or host:port without path or userinfo.';
    }
    normalizedUrl = `https://${trimmed}`;
  }

  try {
    const parsed = new URL(normalizedUrl);
    if (
      !parsed.hostname ||
      parsed.username ||
      parsed.password ||
      (parsed.pathname !== '/' && parsed.pathname !== '') ||
      parsed.search ||
      parsed.hash
    ) {
      return 'Registry server address must not contain userinfo, path, query, or fragment.';
    }
  } catch {
    return 'Invalid registry server address format.';
  }
  return null;
}

export function validateRegistryUsername(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (trimmed.length > 255 || CONTROL_CHAR_REGEX.test(trimmed)) {
    return 'Registry username must be 1–255 printable characters.';
  }
  return null;
}

export function validateRegistrySecret(raw: string): string | null {
  if (!raw) return null;
  if (!raw.trim() || raw.length > 16_384) {
    return 'Registry secret must be 1–16384 non-whitespace bytes.';
  }
  return null;
}

export async function listRegistries(
  filter: ListRegistriesFilter = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<ContainerRegistryDto[]>> {
  const params = new URLSearchParams();
  if (filter.cursor) params.set('cursor', filter.cursor);
  if (filter.limit !== undefined) params.set('limit', String(Math.min(100, Math.max(1, filter.limit))));
  const qs = params.toString();
  return apiClient.request<ContainerRegistryDto[]>(
    `/api/v1/workloads/registries${qs ? `?${qs}` : ''}`,
    { method: 'GET', signal },
  );
}

export async function createRegistry(
  payload: CreateRegistryRequest,
  stepUpToken?: string,
  approvalRequestId?: string,
): Promise<ApiEnvelope<ContainerRegistryDto>> {
  const cleanName = payload.name.trim();
  const cleanUsername = payload.username?.trim() ?? '';
  const body: CreateRegistryRequest = {
    name: cleanName,
    server_address: payload.server_address.trim(),
    tls_verify: payload.tls_verify,
    ...(cleanUsername ? { username: cleanUsername } : {}),
    ...(payload.secret && payload.secret.trim().length > 0 ? { secret: payload.secret } : {}),
  };

  return apiClient.request<ContainerRegistryDto>('/api/v1/workloads/registries', {
    method: 'POST',
    body: JSON.stringify(body),
    stepUpToken,
    approvalRequestId,
    ...(payload.tls_verify === false
      ? {
          stepUpAction: 'registry.create_insecure',
          stepUpTargetId: cleanName,
          stepUpSummary: `Create Insecure Registry (${cleanName})`,
        }
      : {}),
  });
}

export async function updateRegistry(
  id: string,
  payload: UpdateRegistryRequest,
  stepUpToken?: string,
  approvalRequestId?: string,
): Promise<ApiEnvelope<ContainerRegistryDto>> {
  const body: UpdateRegistryRequest = {};
  if (payload.name !== undefined) body.name = payload.name.trim();
  if (payload.server_address !== undefined) body.server_address = payload.server_address.trim();
  if (payload.username !== undefined) body.username = payload.username.trim();
  if (payload.tls_verify !== undefined) body.tls_verify = payload.tls_verify;
  if (payload.clear_credentials) {
    body.clear_credentials = true;
  } else if (payload.secret && payload.secret.trim().length > 0) {
    body.secret = payload.secret;
  }

  return apiClient.request<ContainerRegistryDto>(
    `/api/v1/workloads/registries/${encodeURIComponent(id)}`,
    {
      method: 'PUT',
      body: JSON.stringify(body),
      stepUpToken,
      approvalRequestId,
      stepUpAction: 'registry.rotate',
      stepUpTargetId: id,
      stepUpSummary: 'Update Container Registry Settings / Credentials',
    },
  );
}

export async function deleteRegistry(
  id: string,
  stepUpToken?: string,
  approvalRequestId?: string,
): Promise<ApiEnvelope<{ deleted: boolean; id: string }>> {
  return apiClient.request<{ deleted: boolean; id: string }>(
    `/api/v1/workloads/registries/${encodeURIComponent(id)}`,
    {
      method: 'DELETE',
      stepUpToken,
      approvalRequestId,
      stepUpAction: 'registry.delete',
      stepUpTargetId: id,
      stepUpSummary: 'Delete Container Registry',
    },
  );
}
