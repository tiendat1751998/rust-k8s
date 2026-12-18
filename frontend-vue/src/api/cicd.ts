import { apiClient, type ApiEnvelope } from '@/api/client';
import {
  ACTION_HOST_PACKAGES_MUTATE,
  type HostPackagesOpResultDto,
  type HostPackagesSnapshot,
  type SysOpsMutationOptions,
} from '@/api/sysops';

export const ACTION_HOST_FLEET_SYSTEMD_STEP_UP = 'host.fleet_systemd_op' as const;
export const ACTION_HOST_SYSTEMD_STOP = 'host.systemd_stop' as const;
export { ACTION_HOST_PACKAGES_MUTATE };

export const MAX_FLEET_SYSOPS_NODES = 32;
export const DEFAULT_REGISTRY_V2_LIMIT = 100;
export const MAX_REGISTRY_V2_ITEMS = 200;

export const REGISTRY_AUTH_KIND = {
  NONE: 'none',
  BASIC: 'basic',
  TOKEN: 'token',
} as const;

export type RegistryAuthKindDto =
  (typeof REGISTRY_AUTH_KIND)[keyof typeof REGISTRY_AUTH_KIND];

export const REGISTRY_V2_SOURCE_KIND = {
  WORKSPACE_REGISTRY: 'workspace_registry',
  NODE_LOCAL: 'node_local',
} as const;

export type RegistryV2SourceKind =
  (typeof REGISTRY_V2_SOURCE_KIND)[keyof typeof REGISTRY_V2_SOURCE_KIND];

export const REGISTRY_V2_RESULT_KIND = {
  CATALOG: 'catalog',
  TAGS: 'tags',
  MANIFEST: 'manifest',
} as const;

export const SYSTEMD_ACTION = {
  START: 'start',
  STOP: 'stop',
  RESTART: 'restart',
  STATUS: 'status',
} as const;

export type SystemdAction = (typeof SYSTEMD_ACTION)[keyof typeof SYSTEMD_ACTION];

export const FLEET_PACKAGES_OP_KIND = {
  INSPECT: 'inspect',
  REFRESH_INDEX: 'refresh_index',
  UPGRADE_SECURITY: 'upgrade_security',
  UPGRADE_SELECTED: 'upgrade_selected',
} as const;

export type FleetPackagesOpKind =
  (typeof FLEET_PACKAGES_OP_KIND)[keyof typeof FLEET_PACKAGES_OP_KIND];

export interface RegistrySourceWorkspaceDto {
  id: string;
  name: string;
  registry_url: string;
  auth_kind: RegistryAuthKindDto;
  tls_verify: boolean;
}

export interface RegistrySourceNodeDto {
  node_id: string;
  hostname: string;
  local_registry_5000: boolean;
  default_endpoint_url?: string | null;
}

export interface RegistrySourcesResponse {
  workspace_registries: RegistrySourceWorkspaceDto[];
  node_local_sources: RegistrySourceNodeDto[];
}

export interface RegistryTargetFields {
  source_kind: RegistryV2SourceKind;
  registry_id?: string | null;
  node_id?: string | null;
  endpoint_url?: string | null;
  allow_private_lan?: boolean;
}

export interface RegistryCatalogHttpRequest extends RegistryTargetFields {
  limit?: number | null;
}

export interface RegistryTagsHttpRequest extends RegistryTargetFields {
  repository: string;
  limit?: number | null;
}

export interface RegistryManifestHttpRequest extends RegistryTargetFields {
  repository: string;
  reference: string;
}

export interface RegistryLayerSummaryDto {
  digest: string;
  media_type: string;
  size_bytes: number;
}

export interface DockerRegistryV2CatalogResult {
  kind: typeof REGISTRY_V2_RESULT_KIND.CATALOG;
  repositories: string[];
  truncated: boolean;
}

export interface DockerRegistryV2TagsResult {
  kind: typeof REGISTRY_V2_RESULT_KIND.TAGS;
  repository: string;
  tags: string[];
  truncated: boolean;
}

export interface DockerRegistryV2ManifestResult {
  kind: typeof REGISTRY_V2_RESULT_KIND.MANIFEST;
  repository: string;
  reference: string;
  digest: string;
  media_type: string;
  schema_version: number;
  architecture?: string | null;
  os?: string | null;
  total_size_bytes: number;
  layer_count: number;
  layers: RegistryLayerSummaryDto[];
}

export type DockerRegistryV2Result =
  | DockerRegistryV2CatalogResult
  | DockerRegistryV2TagsResult
  | DockerRegistryV2ManifestResult;

export interface FleetSystemdRequest {
  node_ids: string[];
  unit: string;
  action: SystemdAction;
}

export interface FleetSystemdNodeResultDto {
  node_id: string;
  hostname: string;
  ok: boolean;
  output?: string | null;
  detail?: unknown;
  error?: string | null;
}

export interface FleetSystemdResponse {
  unit: string;
  action: SystemdAction;
  total_nodes: number;
  succeeded_count: number;
  failed_count: number;
  results: FleetSystemdNodeResultDto[];
  warnings: string[];
}

export type FleetPackagesOp =
  | { kind: typeof FLEET_PACKAGES_OP_KIND.INSPECT }
  | { kind: typeof FLEET_PACKAGES_OP_KIND.REFRESH_INDEX }
  | { kind: typeof FLEET_PACKAGES_OP_KIND.UPGRADE_SECURITY }
  | { kind: typeof FLEET_PACKAGES_OP_KIND.UPGRADE_SELECTED; packages: string[] };

export interface FleetPackagesRequest {
  node_ids: string[];
  op: FleetPackagesOp;
}

export interface FleetPackagesNodeResultDto {
  node_id: string;
  hostname: string;
  ok: boolean;
  snapshot?: HostPackagesSnapshot | null;
  op_result?: HostPackagesOpResultDto | null;
  error?: string | null;
}

export interface FleetPackagesResponse {
  op: string;
  total_nodes: number;
  succeeded_count: number;
  failed_count: number;
  total_upgradable: number;
  security_upgradable: number;
  reboot_required_nodes: number;
  results: FleetPackagesNodeResultDto[];
  warnings: string[];
}

export interface FleetSysOpsCallOptions extends SysOpsMutationOptions {
  targetBinding?: string;
}

function cmpAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function normalizeSortedFleetNodeIds(nodeIds: readonly string[]): string[] {
  const deduped = new Set<string>();
  for (const raw of nodeIds) {
    const clean = raw.trim().toLowerCase();
    if (clean) deduped.add(clean);
  }
  return Array.from(deduped).sort(cmpAscii);
}

async function computeSortedNodesSha256Prefix16(nodeIds: readonly string[]): Promise<string> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('WebCrypto SHA-256 is unavailable in this browser context.');
  }
  const sorted = normalizeSortedFleetNodeIds(nodeIds);
  const bytes = new TextEncoder().encode(sorted.join(','));
  const digest = await subtle.digest('SHA-256', bytes);
  const hex = Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  return hex.slice(0, 16);
}

/**
 * 1:1 parity with `crates/control-plane/src/inventory/sysops/fleet.rs::fleet_systemd_target_binding`.
 */
export async function computeFleetSystemdTargetBinding(
  unit: string,
  action: SystemdAction,
  nodeIds: readonly string[],
): Promise<string> {
  const hash16 = await computeSortedNodesSha256Prefix16(nodeIds);
  return `${unit.trim()}:${action}:${hash16}`;
}

/**
 * 1:1 parity with `crates/control-plane/src/inventory/sysops/fleet.rs::fleet_packages_target_binding`.
 */
export async function computeFleetPackagesTargetBinding(
  opKind: FleetPackagesOpKind,
  nodeIds: readonly string[],
): Promise<string> {
  const hash16 = await computeSortedNodesSha256Prefix16(nodeIds);
  return `${opKind.trim()}:${hash16}`;
}

/**
 * 1:1 parity with `crates/control-plane/src/inventory/sysops/fleet.rs:444-449`.
 */
export function buildFleetSystemdApprovalPayload(input: {
  unit: string;
  action: SystemdAction;
  node_ids: readonly string[];
}): Record<string, unknown> {
  return {
    op: 'fleet_systemd',
    unit: input.unit.trim(),
    action: input.action,
    node_ids: normalizeSortedFleetNodeIds(input.node_ids),
  };
}

/**
 * 1:1 parity with `crates/control-plane/src/inventory/sysops/fleet.rs:851-855`.
 */
export function buildFleetPackagesApprovalPayload(input: {
  op: FleetPackagesOp;
  node_ids: readonly string[];
}): Record<string, unknown> {
  const packages: string[] = [];
  if (input.op.kind === FLEET_PACKAGES_OP_KIND.UPGRADE_SELECTED) {
    const seen = new Set<string>();
    for (const raw of input.op.packages) {
      const clean = raw.trim();
      if (clean && !seen.has(clean)) {
        seen.add(clean);
        packages.push(clean);
      }
    }
  }
  return {
    op: input.op.kind,
    node_ids: normalizeSortedFleetNodeIds(input.node_ids),
    packages,
  };
}

function buildRegistryTargetWireBody(body: RegistryTargetFields): RegistryTargetFields {
  const isNodeLocal = body.source_kind === REGISTRY_V2_SOURCE_KIND.NODE_LOCAL;
  const regId = body.registry_id?.trim() || undefined;
  const nodeId = isNodeLocal ? body.node_id?.trim() || undefined : undefined;
  const endpointUrl = isNodeLocal ? body.endpoint_url?.trim() || undefined : undefined;
  return {
    source_kind: body.source_kind,
    ...(regId ? { registry_id: regId } : {}),
    ...(nodeId ? { node_id: nodeId } : {}),
    ...(endpointUrl ? { endpoint_url: endpointUrl } : {}),
    ...(isNodeLocal && body.allow_private_lan ? { allow_private_lan: true } : {}),
  };
}

export function listRegistrySources(
  signal?: AbortSignal,
): Promise<ApiEnvelope<RegistrySourcesResponse>> {
  return apiClient.request<RegistrySourcesResponse>('/api/v1/cicd/registries/sources', {
    method: 'GET',
    signal,
  });
}

export function getRegistryCatalog(
  body: RegistryCatalogHttpRequest,
  signal?: AbortSignal,
): Promise<ApiEnvelope<DockerRegistryV2CatalogResult>> {
  const wire: RegistryCatalogHttpRequest = {
    ...buildRegistryTargetWireBody(body),
    ...(typeof body.limit === 'number' && Number.isFinite(body.limit)
      ? { limit: Math.min(MAX_REGISTRY_V2_ITEMS, Math.max(1, Math.trunc(body.limit))) }
      : {}),
  };
  return apiClient.request<DockerRegistryV2CatalogResult>('/api/v1/cicd/registries/catalog', {
    method: 'POST',
    body: JSON.stringify(wire),
    signal,
  });
}

export function getRegistryTags(
  body: RegistryTagsHttpRequest,
  signal?: AbortSignal,
): Promise<ApiEnvelope<DockerRegistryV2TagsResult>> {
  const wire: RegistryTagsHttpRequest = {
    ...buildRegistryTargetWireBody(body),
    repository: body.repository.trim(),
    ...(typeof body.limit === 'number' && Number.isFinite(body.limit)
      ? { limit: Math.min(MAX_REGISTRY_V2_ITEMS, Math.max(1, Math.trunc(body.limit))) }
      : {}),
  };
  return apiClient.request<DockerRegistryV2TagsResult>('/api/v1/cicd/registries/tags', {
    method: 'POST',
    body: JSON.stringify(wire),
    signal,
  });
}

export function getRegistryManifest(
  body: RegistryManifestHttpRequest,
  signal?: AbortSignal,
): Promise<ApiEnvelope<DockerRegistryV2ManifestResult>> {
  const wire: RegistryManifestHttpRequest = {
    ...buildRegistryTargetWireBody(body),
    repository: body.repository.trim(),
    reference: body.reference.trim(),
  };
  return apiClient.request<DockerRegistryV2ManifestResult>('/api/v1/cicd/registries/manifest', {
    method: 'POST',
    body: JSON.stringify(wire),
    signal,
  });
}

export function runFleetSystemd(
  body: FleetSystemdRequest,
  opts?: FleetSysOpsCallOptions,
): Promise<ApiEnvelope<FleetSystemdResponse>> {
  const unit = body.unit.trim();
  const nodeIds = normalizeSortedFleetNodeIds(body.node_ids);
  const wireBody: FleetSystemdRequest = {
    node_ids: nodeIds,
    unit,
    action: body.action,
  };
  const isMutating = body.action !== SYSTEMD_ACTION.STATUS;
  return apiClient.request<FleetSystemdResponse>('/api/v1/sysops/fleet/systemd', {
    method: 'POST',
    body: JSON.stringify(wireBody),
    signal: opts?.signal,
    ...(isMutating
      ? {
          stepUpToken: opts?.stepUpToken,
          approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
          stepUpAction: ACTION_HOST_FLEET_SYSTEMD_STEP_UP,
          stepUpTargetId: opts?.targetBinding,
          stepUpSummary: `Fleet Systemd ${body.action} ${unit} (${nodeIds.length} host${nodeIds.length === 1 ? '' : 's'})`,
        }
      : {}),
  });
}

export function runFleetPackages(
  body: FleetPackagesRequest,
  opts?: FleetSysOpsCallOptions,
): Promise<ApiEnvelope<FleetPackagesResponse>> {
  const nodeIds = normalizeSortedFleetNodeIds(body.node_ids);
  const op: FleetPackagesOp =
    body.op.kind === FLEET_PACKAGES_OP_KIND.UPGRADE_SELECTED
      ? {
          kind: FLEET_PACKAGES_OP_KIND.UPGRADE_SELECTED,
          packages: body.op.packages.map((p) => p.trim()).filter(Boolean),
        }
      : { kind: body.op.kind };
  const wireBody: FleetPackagesRequest = {
    node_ids: nodeIds,
    op,
  };
  const isMutating = op.kind !== FLEET_PACKAGES_OP_KIND.INSPECT;
  return apiClient.request<FleetPackagesResponse>('/api/v1/sysops/fleet/packages', {
    method: 'POST',
    body: JSON.stringify(wireBody),
    signal: opts?.signal,
    ...(isMutating
      ? {
          stepUpToken: opts?.stepUpToken,
          approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
          stepUpAction: ACTION_HOST_PACKAGES_MUTATE,
          stepUpTargetId: opts?.targetBinding,
          stepUpSummary: `Fleet OS Packages ${op.kind} (${nodeIds.length} host${nodeIds.length === 1 ? '' : 's'})`,
        }
      : {}),
  });
}
