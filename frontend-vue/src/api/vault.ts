import { apiClient, type ApiEnvelope } from '@/api/client';

export const MAX_VAULT_SECRET_NAME_LEN = 128;
export const MAX_VAULT_SECRET_VALUE_BYTES = 64 * 1024;

export const VAULT_SECRET_KIND = {
  POSTGRES_DSN: 'postgres_dsn',
  REDIS_URL: 'redis_url',
  S3_ACCESS_SECRET: 's3_access_secret',
  BEARER_TOKEN: 'bearer_token',
  GENERIC_SECRET: 'generic_secret',
} as const;

export type VaultSecretKind =
  (typeof VAULT_SECRET_KIND)[keyof typeof VAULT_SECRET_KIND];

export const VAULT_SECRET_KIND_LABELS: Record<VaultSecretKind, string> = {
  [VAULT_SECRET_KIND.POSTGRES_DSN]: 'PostgreSQL DSN',
  [VAULT_SECRET_KIND.REDIS_URL]: 'Redis URL',
  [VAULT_SECRET_KIND.S3_ACCESS_SECRET]: 'S3 Access Credentials',
  [VAULT_SECRET_KIND.BEARER_TOKEN]: 'Bearer Token',
  [VAULT_SECRET_KIND.GENERIC_SECRET]: 'Generic Secret',
};

export const ACTION_VAULT_SECRET_CREATE = 'vault.secret.create' as const;
export const ACTION_VAULT_SECRET_ROTATE = 'vault.secret.rotate' as const;
export const ACTION_VAULT_SECRET_DELETE = 'vault.secret.delete' as const;

const VAULT_REF_REGEX =
  /^vault:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const LEGACY_ENV_REF_REGEX = /^env:[A-Z0-9_]{1,128}$/;

export interface VaultSecretMetadataDto {
  id: string;
  secret_ref: string;
  workspace_id: string;
  name: string;
  secret_kind: VaultSecretKind;
  scoped_node_id: string | null;
  key_version: number;
  secret_hint: string;
  description?: string | null;
  created_by: string | null;
  created_at: string;
  updated_at: string;
  rotated_at?: string | null;
}

export type VaultSecretMetadata = VaultSecretMetadataDto;

export interface CreateVaultSecretRequest {
  name: string;
  secret_kind: VaultSecretKind;
  secret_value: string;
  scoped_node_id?: string | null;
}

export interface RotateVaultSecretRequest {
  secret_value: string;
  description?: string | null;
}

export interface DeleteVaultSecretResponse {
  id: string;
  deleted: boolean;
}

export function isVaultSecretRef(raw: string | null | undefined): boolean {
  return Boolean(raw && VAULT_REF_REGEX.test(raw.trim()));
}

export function isLegacyEnvSecretRef(raw: string | null | undefined): boolean {
  return Boolean(raw && LEGACY_ENV_REF_REGEX.test(raw.trim()));
}

export function formatVaultSecretKindLabel(kind: string): string {
  return VAULT_SECRET_KIND_LABELS[kind as VaultSecretKind] ?? kind;
}

export async function listVaultSecrets(
  signal?: AbortSignal,
): Promise<ApiEnvelope<VaultSecretMetadataDto[]>> {
  return apiClient.request<VaultSecretMetadataDto[]>('/api/v1/vault/secrets', {
    method: 'GET',
    signal,
  });
}

export async function createVaultSecret(
  payload: CreateVaultSecretRequest,
  opts?: { stepUpToken?: string; signal?: AbortSignal },
): Promise<ApiEnvelope<VaultSecretMetadataDto>> {
  const cleanName = payload.name.trim();
  return apiClient.request<VaultSecretMetadataDto>('/api/v1/vault/secrets', {
    method: 'POST',
    body: JSON.stringify({
      name: cleanName,
      secret_kind: payload.secret_kind,
      secret_value: payload.secret_value,
      scoped_node_id: payload.scoped_node_id?.trim() || null,
    }),
    signal: opts?.signal,
    stepUpToken: opts?.stepUpToken,
    stepUpAction: ACTION_VAULT_SECRET_CREATE,
    stepUpTargetId: cleanName,
    stepUpSummary: `Create Vault Secret (${cleanName})`,
  });
}

export async function rotateVaultSecret(
  secretId: string,
  payload: RotateVaultSecretRequest,
  stepUpToken?: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<VaultSecretMetadataDto>> {
  const cleanDescription = payload.description?.trim();
  return apiClient.request<VaultSecretMetadataDto>(
    `/api/v1/vault/secrets/${encodeURIComponent(secretId)}`,
    {
      method: 'PUT',
      body: JSON.stringify({
        secret_value: payload.secret_value,
        ...(cleanDescription ? { description: cleanDescription } : {}),
      }),
      signal,
      stepUpToken,
      stepUpAction: ACTION_VAULT_SECRET_ROTATE,
      stepUpTargetId: secretId,
      stepUpSummary: `Rotate Vault Secret (${secretId.slice(0, 8)})`,
    },
  );
}

export async function deleteVaultSecret(
  secretId: string,
  opts?: { stepUpToken?: string; signal?: AbortSignal },
): Promise<ApiEnvelope<DeleteVaultSecretResponse>> {
  return apiClient.request<DeleteVaultSecretResponse>(
    `/api/v1/vault/secrets/${encodeURIComponent(secretId)}`,
    {
      method: 'DELETE',
      signal: opts?.signal,
      stepUpToken: opts?.stepUpToken,
      stepUpAction: ACTION_VAULT_SECRET_DELETE,
      stepUpTargetId: secretId,
      stepUpSummary: `Delete Vault Secret (${secretId.slice(0, 8)})`,
    },
  );
}
