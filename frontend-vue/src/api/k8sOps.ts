import { ApiError, apiClient, type ApiEnvelope, type RequestOptions } from '@/api/client';
import { sanitizeStepUpToken } from '@/api/dockerOps';
import { NIL_CLUSTER_UUID, normalizeClusterTargetId, type HelmManifestResourceDto, type K8sManifestDiffDocDto } from '@/api/k8sExtended';
import {
  K8S_EXPLORER_KIND, K8S_EXPLORER_KINDS_LIST, MAX_K8S_EXPLORER_LIMIT, isClusterScopedExplorerKind,
  k8sExplorerCanonicalKind, normalizeK8sExplorerKind, type K8sExplorerKind, type K8sExplorerListResponse,
} from '@/api/workloads';

const enc = encodeURIComponent;

export const K8S_OPS_EXPLORER_KIND = { ...K8S_EXPLORER_KIND, SECRET: 'secret' } as const;
export type K8sOpsExplorerKind = (typeof K8S_OPS_EXPLORER_KIND)[keyof typeof K8S_OPS_EXPLORER_KIND];

export const K8S_OPS_EXPLORER_KINDS_LIST: readonly { kind: K8sOpsExplorerKind; label: string }[] = [
  ...K8S_EXPLORER_KINDS_LIST.slice(0, 10),
  { kind: K8S_OPS_EXPLORER_KIND.SECRET, label: 'Secrets' },
  ...K8S_EXPLORER_KINDS_LIST.slice(10),
] as const;

export const K8S_WORKLOAD_KIND = { DEPLOYMENT: 'deployment', STATEFUL_SET: 'stateful_set', DAEMON_SET: 'daemon_set' } as const;
export type K8sWorkloadKind = (typeof K8S_WORKLOAD_KIND)[keyof typeof K8S_WORKLOAD_KIND];
export const SECRET_VALUE_ENCODING = { UTF8: 'utf8', BASE64_BINARY: 'base64_binary' } as const;
export type SecretValueEncoding = (typeof SECRET_VALUE_ENCODING)[keyof typeof SECRET_VALUE_ENCODING];
export const SECRET_WRITE_ENCODING = { UTF8: 'utf8', BASE64: 'base64' } as const;
export type SecretWriteEncoding = (typeof SECRET_WRITE_ENCODING)[keyof typeof SECRET_WRITE_ENCODING];
export const SECRET_UPDATE_MODE = { REPLACE: 'replace', MERGE: 'merge' } as const;
export type SecretUpdateMode = (typeof SECRET_UPDATE_MODE)[keyof typeof SECRET_UPDATE_MODE];
export const DRAIN_POD_DISPOSITION = {
  EVICT: 'evict', EVICTED: 'evicted', ALREADY_GONE: 'already_gone',
  SKIP_DAEMONSET: 'skip_daemonset', SKIP_MIRROR: 'skip_mirror', SKIP_COMPLETED: 'skip_completed',
  BLOCKED_EMPTY_DIR: 'blocked_empty_dir', BLOCKED_STANDALONE: 'blocked_standalone',
  PDB_BLOCKED: 'pdb_blocked', FAILED: 'failed',
} as const;
export type DrainPodDisposition = (typeof DRAIN_POD_DISPOSITION)[keyof typeof DRAIN_POD_DISPOSITION];
export const HELM_REPO_AUTH_KIND = { NONE: 'none', BASIC: 'basic', BEARER: 'bearer' } as const;
export type HelmRepoAuthKind = (typeof HELM_REPO_AUTH_KIND)[keyof typeof HELM_REPO_AUTH_KIND];
export const HELM_REPO_SYNC_STATUS = { OK: 'ok', ERROR: 'error' } as const;
export type HelmRepoSyncStatus = (typeof HELM_REPO_SYNC_STATUS)[keyof typeof HELM_REPO_SYNC_STATUS];
export const HELM_RENDERER_KIND = { HELM_BIN_TEMPLATE: 'helm_bin_template', RENDERED_MANIFEST: 'rendered_manifest' } as const;
export type HelmRendererKind = (typeof HELM_RENDERER_KIND)[keyof typeof HELM_RENDERER_KIND];
export const HELM_DEPLOY_OP = { INSTALL: 'install', UPGRADE: 'upgrade' } as const;
export type HelmDeployOp = (typeof HELM_DEPLOY_OP)[keyof typeof HELM_DEPLOY_OP];

export const ACTION_K8S_KUBE_SYSTEM_MUTATE = 'k8s.kube_system.mutate';
export const ACTION_K8S_SECRET_MUTATE = 'k8s.secret.mutate';
export const ACTION_HOST_DRAIN = 'host.drain';
export const ACTION_HELM_REPO_MUTATE = 'helm.repo.mutate';
export const ACTION_HELM_REPO_DELETE = 'helm.repo.delete';
export const ACTION_HELM_INSTALL = 'helm.install';
export const ACTION_HELM_UPGRADE = 'helm.upgrade';
export const STEP_UP_K8S_RESOURCE_APPLY = 'k8s.resource.apply';
export const STEP_UP_K8S_RESOURCE_DELETE = 'k8s.resource.delete';
export const STEP_UP_K8S_SECRET_REVEAL = 'k8s.secret.reveal';
export const STEP_UP_K8S_SECRET_MUTATE = 'k8s.secret.mutate';
export const STEP_UP_HELM_REPO_MUTATE = 'helm.repo.mutate';
export const STEP_UP_HELM_REPO_DELETE = 'helm.repo.delete';
export const STEP_UP_HELM_INSTALL = 'helm.install';
export const STEP_UP_HELM_UPGRADE = 'helm.upgrade';

export const HELM_RELEASE_SECRET_TYPE = 'helm.sh/release.v1';
export const SA_TOKEN_SECRET_TYPE = 'kubernetes.io/service-account-token';
export const KUBE_SYSTEM_NAMESPACE = 'kube-system';
export const MAX_K8S_REPLICAS = 500;
export const MIN_K8S_DRAIN_TIMEOUT_SECS = 15;
export const MAX_K8S_DRAIN_TIMEOUT_SECS = 240;
export const DEFAULT_K8S_DRAIN_TIMEOUT_SECS = 90;
export const MAX_K8S_DRAIN_GRACE_PERIOD_SECS = 3600;
export const MAX_K8S_SECRET_DATA_BYTES = 1024 * 1024;
export const MAX_K8S_YAML_BYTES = 384 * 1024;

export interface K8sOpsCallOptions { approvalRequestId?: string; signal?: AbortSignal }
export interface K8sResourceYamlResponse { yaml: string; resource_version: string | null; uid: string | null; masked: boolean }
export interface K8sYamlDryRunDiffRequest { yaml: string; expected_resource_version?: string; cluster_id?: string }
export interface K8sYamlDryRunDiffResponse {
  before_yaml: string; after_yaml: string; unified_diff: string; changed: boolean;
  live_resource_version: string | null; stale: boolean; has_privileged_scope: boolean;
}
export interface K8sYamlApplyRequest { yaml: string; expected_resource_version: string; cluster_id?: string }
export interface K8sYamlApplyResponse {
  applied: boolean; cluster_id: string; kind: string; namespace: string | null;
  name: string; resource_version: string | null; action: string;
}
export interface K8sSecretMetadataDto {
  name: string; namespace: string; secret_type: string; key_names: string[]; keys_count: number;
  resource_version: string | null; immutable: boolean; managed_by_helm: boolean; created_at: string | null;
}
export interface K8sSecretListResponse { cluster_id: string; items: K8sSecretMetadataDto[] }
export interface K8sSecretRevealedEntryDto { key: string; encoding: SecretValueEncoding; value: string; size_bytes: number }
export interface K8sSecretRevealResponse {
  name: string; namespace: string; secret_type: string; resource_version: string | null;
  immutable: boolean; entries: K8sSecretRevealedEntryDto[];
}
export interface SecretEntryInput { key: string; encoding: SecretWriteEncoding; value: string }
export interface UpdateK8sSecretRequest {
  cluster_id?: string; expected_resource_version: string; mode: SecretUpdateMode;
  entries?: SecretEntryInput[]; remove_keys?: string[];
}
export interface K8sSecretUpdateResponse {
  updated: boolean; cluster_id: string; namespace: string; name: string;
  resource_version: string | null; keys_count: number; key_names: string[];
}
export interface K8sWorkloadRevisionDto {
  revision: number; resource_name: string; images: string[]; change_cause: string | null;
  created_at: string | null; replicas: number | null; is_current: boolean;
}
export interface K8sWorkloadRevisionsResponse {
  cluster_id: string; kind: K8sWorkloadKind; namespace: string; name: string; revisions: K8sWorkloadRevisionDto[];
}
export interface K8sWorkloadScaleResponse { scaled: boolean; kind: string; namespace: string; name: string; replicas: number }
export interface K8sWorkloadRestartResponse { restarted: boolean; kind: string; namespace: string; name: string; restarted_at: string }
export interface K8sWorkloadRollbackResponse { rolled_back: boolean; kind: string; namespace: string; name: string; revision: number }
export interface TriggerCronJobResponse { job_name: string; namespace: string; cronjob_name: string; uid: string | null }
export interface K8sDrainNodeRequest {
  cluster_id?: string; dry_run?: boolean; ignore_empty_dir?: boolean;
  force_delete_standalone?: boolean; grace_period_secs?: number | null; timeout_secs?: number;
}
export interface K8sDrainPodResultDto {
  namespace: string; name: string; disposition: DrainPodDisposition; reason?: string | null; attempts: number;
}
export interface K8sNodeDrainResponse {
  node_name: string; dry_run: boolean; cordoned: boolean; evicted_count: number; skipped_count: number;
  pdb_blocked_count: number; failed_count: number; timed_out: boolean; pods: K8sDrainPodResultDto[];
}
export interface HelmRepoDto {
  id: string; workspace_id: string; name: string; url: string; auth_kind: HelmRepoAuthKind;
  username: string | null; has_auth: boolean; auth_key_version: number; has_ca_cert: boolean;
  last_synced_at: string | null; last_sync_status: HelmRepoSyncStatus | null; last_sync_error: string | null;
  charts_count: number; index_etag: string | null; index_sha256: string | null; created_at: string; updated_at: string;
}
export interface CreateHelmRepoRequest {
  name: string; url: string; auth_kind: HelmRepoAuthKind; username?: string; secret?: string; ca_cert_pem?: string;
}
export interface UpdateHelmRepoRequest {
  name?: string; url?: string; auth_kind?: HelmRepoAuthKind; username?: string;
  secret?: string; ca_cert_pem?: string; clear_ca_cert?: boolean;
}
export interface HelmRepoSyncResponse { repo: HelmRepoDto; charts_count: number; total_versions: number }
export interface HelmChartVersionDto {
  version: string; app_version: string | null; description: string | null;
  created: string | null; digest: string | null; urls: string[];
}
export interface HelmChartSummaryDto {
  name: string; latest_version: string; app_version: string | null; description: string | null; versions: HelmChartVersionDto[];
}
export interface HelmRepoChartsResponse { repo_id: string; repo_name: string; total: number; charts: HelmChartSummaryDto[] }
export interface HelmChartInspectResponse {
  repo_id: string; chart: string; version: string; app_version: string | null; description: string | null;
  digest_sha256: string; size_bytes: number; chart_yaml: string | null; values_yaml: string | null; readme_md: string | null;
}
export interface HelmReleaseUpgradeRequest {
  cluster_id?: string; repo_id?: string; chart?: string; version?: string;
  values_yaml?: string; rendered_manifest?: string; description?: string; dry_run?: boolean;
}
export interface HelmReleaseInstallRequest extends HelmReleaseUpgradeRequest { name: string; namespace?: string }
export interface HelmDeployDryRunResponse {
  dry_run: true; name: string; namespace: string; next_revision: number; chart: string; chart_version: string;
  renderer: HelmRendererKind; has_privileged_scope: boolean; resources: HelmManifestResourceDto[];
  rendered_manifest: string; manifest_sha256?: string; diff: K8sManifestDiffDocDto[];
}
export interface HelmDeployExecuteResponse {
  installed: boolean; upgraded: boolean; name: string; namespace: string; revision: number; status: string;
  chart: string; chart_version: string; renderer: HelmRendererKind; applied_resources: number;
}
export type HelmDeployResponse = HelmDeployDryRunResponse | HelmDeployExecuteResponse;

export function normalizeK8sOpsKind(raw: string): K8sOpsExplorerKind {
  const norm = raw.trim().toLowerCase();
  return norm === K8S_OPS_EXPLORER_KIND.SECRET || norm === 'secrets'
    ? K8S_OPS_EXPLORER_KIND.SECRET
    : normalizeK8sExplorerKind(norm);
}
export function k8sOpsCanonicalKind(kind: K8sOpsExplorerKind | string): string {
  const norm = normalizeK8sOpsKind(kind);
  return norm === K8S_OPS_EXPLORER_KIND.SECRET ? 'secret' : k8sExplorerCanonicalKind(norm as K8sExplorerKind);
}
export function isK8sOpsClusterScoped(kind: K8sOpsExplorerKind | string): boolean {
  const norm = normalizeK8sOpsKind(kind);
  return norm !== K8S_OPS_EXPLORER_KIND.SECRET && isClusterScopedExplorerKind(norm as K8sExplorerKind);
}
export function isK8sOpsRolloutKind(kind: K8sOpsExplorerKind | string): boolean {
  const norm = normalizeK8sOpsKind(kind);
  return norm === K8S_OPS_EXPLORER_KIND.DEPLOYMENT || norm === K8S_OPS_EXPLORER_KIND.STATEFULSET || norm === K8S_OPS_EXPLORER_KIND.DAEMONSET;
}
export function toK8sWorkloadKind(kind: K8sOpsExplorerKind | string): K8sWorkloadKind {
  const norm = normalizeK8sOpsKind(kind);
  if (norm === K8S_OPS_EXPLORER_KIND.STATEFULSET) return K8S_WORKLOAD_KIND.STATEFUL_SET;
  if (norm === K8S_OPS_EXPLORER_KIND.DAEMONSET) return K8S_WORKLOAD_KIND.DAEMON_SET;
  return K8S_WORKLOAD_KIND.DEPLOYMENT;
}
export const isKubeSystemNamespace = (ns: string | null | undefined): boolean =>
  (ns ?? '').trim().toLowerCase() === KUBE_SYSTEM_NAMESPACE;
export const isPrivilegedK8sResource = (kind: K8sOpsExplorerKind | string, ns: string | null | undefined): boolean =>
  isK8sOpsClusterScoped(kind) || isKubeSystemNamespace(ns);
export const parseSecretTypeFromSummary = (summary: string | null | undefined): string =>
  (summary ?? '').match(/^type=([^,]+)/i)?.[1]?.trim() || 'Opaque';
export const isHelmReleaseSecret = (name: string, secretType?: string | null): boolean =>
  secretType === HELM_RELEASE_SECRET_TYPE || name.startsWith('sh.helm.release.v1.');
export const isElevatedK8sSecret = (ns: string, secretType?: string | null): boolean =>
  isKubeSystemNamespace(ns) || secretType === SA_TOKEN_SECRET_TYPE;
export const isConflictError = (err: unknown): boolean =>
  err instanceof ApiError && (err.status === 409 || err.code === 'CONFLICT');
export const isHelmRendererUnavailableError = (err: unknown): boolean =>
  err instanceof ApiError && err.status === 422 && err.message.includes('HELM_RENDERER_UNAVAILABLE');

const cleanCid = (clusterId?: string | null): string | undefined => {
  const t = clusterId?.trim();
  return t && t !== 'all' ? t : undefined;
};
const effNs = (kind: K8sOpsExplorerKind | string, ns?: string | null): string =>
  isK8sOpsClusterScoped(kind) ? '_' : (ns?.trim() || 'default');
const clampInt = (n: number, min: number, max: number): number => Math.max(min, Math.min(max, Math.round(n)));
const resPath = (kind: K8sOpsExplorerKind | string, ns: string | null | undefined, name: string, suffix = ''): string =>
  `/api/v1/workloads/k8s/resources/${enc(k8sOpsCanonicalKind(kind))}/${enc(effNs(kind, ns))}/${enc(name)}${suffix}`;
const wlPath = (kind: K8sWorkloadKind | K8sOpsExplorerKind | string, ns: string, name: string, suffix: string): string =>
  `/api/v1/workloads/k8s/workloads/${enc(toK8sWorkloadKind(kind))}/${enc(ns)}/${enc(name)}${suffix}`;
const cidQs = (clusterId?: string | null): string => {
  const cid = cleanCid(clusterId);
  return cid ? `?cluster_id=${enc(cid)}` : '';
};

function govOpts(
  method: string,
  opts: { body?: unknown; stepUpToken?: string; callOpts?: K8sOpsCallOptions; stepUpMeta?: { action: string; targetId: string; summary: string } } = {},
): RequestOptions {
  const cleanStepUp = sanitizeStepUpToken(opts.stepUpToken);
  const apr = opts.callOpts?.approvalRequestId?.trim();
  return {
    method,
    ...(opts.body !== undefined ? { body: JSON.stringify(opts.body) } : {}),
    signal: opts.callOpts?.signal,
    ...(cleanStepUp ? { stepUpToken: cleanStepUp } : {}),
    ...(apr ? { approvalRequestId: apr } : {}),
    ...(opts.stepUpMeta ? { stepUpAction: opts.stepUpMeta.action, stepUpTargetId: opts.stepUpMeta.targetId, stepUpSummary: opts.stepUpMeta.summary } : {}),
  };
}

function encodeU64Be(len: number): Uint8Array {
  const buf = new Uint8Array(8);
  const view = new DataView(buf.buffer);
  view.setUint32(0, Math.floor(len / 0x1_0000_0000), false);
  view.setUint32(4, len >>> 0, false);
  return buf;
}

function decodeBase64Bytes(raw: string): Uint8Array {
  const bin = atob(raw.trim());
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

export async function sha256HexBytes(bytes: Uint8Array): Promise<string> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) return '';
  const digest = await subtle.digest('SHA-256', bytes.slice().buffer);
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
}
export const sha256HexUtf8 = (text: string): Promise<string> => sha256HexBytes(new TextEncoder().encode(text));

/** Byte-for-byte parity with `k8s_secrets::compute_entries_sha256` (zero plaintext in 4-Eyes JSON). */
export async function computeSecretEntriesSha256(
  mode: SecretUpdateMode, entries: readonly SecretEntryInput[], removeKeys: readonly string[],
): Promise<string> {
  const te = new TextEncoder();
  const chunks: Uint8Array[] = [te.encode('k8sagents-k8s-secret-mutate-v1:'), te.encode(mode === SECRET_UPDATE_MODE.REPLACE ? 'replace\0' : 'merge\0')];
  const sorted = [...entries].map((e) => ({ key: e.key.trim(), encoding: e.encoding, value: e.value }))
    .filter((e) => e.key.length > 0).sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
  for (const e of sorted) {
    const kb = te.encode(e.key);
    const vb = e.encoding === SECRET_WRITE_ENCODING.BASE64 ? decodeBase64Bytes(e.value) : te.encode(e.value);
    chunks.push(encodeU64Be(kb.length), kb, encodeU64Be(vb.length), vb);
  }
  chunks.push(te.encode(':remove:'));
  for (const rm of Array.from(new Set(removeKeys.map((k) => k.trim()).filter(Boolean))).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))) {
    const rb = te.encode(rm);
    chunks.push(encodeU64Be(rb.length), rb);
  }
  const merged = new Uint8Array(chunks.reduce((acc, c) => acc + c.length, 0));
  let off = 0;
  for (const c of chunks) { merged.set(c, off); off += c.length; }
  return sha256HexBytes(merged);
}

// Canonical 4-Eyes Approval Payload Builders (1:1 Backend Parity, Zero Plaintext Secrets)
export async function buildK8sYamlApplyApprovalPayload(opts: {
  clusterId?: string | null; kind: K8sOpsExplorerKind | string; namespace?: string | null;
  name: string; expectedResourceVersion: string; yaml: string;
}): Promise<Record<string, unknown>> {
  return {
    action: 'apply_yaml', cluster_id: normalizeClusterTargetId(opts.clusterId),
    kind: k8sOpsCanonicalKind(opts.kind), namespace: effNs(opts.kind, opts.namespace),
    name: opts.name.trim(), expected_resource_version: opts.expectedResourceVersion.trim(),
    yaml_sha256: await sha256HexUtf8(opts.yaml),
  };
}

export const buildK8sSecretRevealApprovalPayload = (opts: {
  clusterId?: string | null; namespace: string; name: string; secretType: string;
}): Record<string, unknown> => ({
  action: 'reveal_secret', cluster_id: normalizeClusterTargetId(opts.clusterId),
  namespace: opts.namespace.trim(), name: opts.name.trim(), secret_type: opts.secretType.trim() || 'Opaque',
});

export async function buildK8sSecretUpdateApprovalPayload(opts: {
  clusterId?: string | null; namespace: string; name: string; secretType: string;
  mode: SecretUpdateMode; expectedResourceVersion: string;
  entries: readonly SecretEntryInput[]; finalKeyNames: readonly string[]; removeKeys: readonly string[];
}): Promise<Record<string, unknown>> {
  const sortedRm = Array.from(new Set(opts.removeKeys.map((k) => k.trim()).filter(Boolean))).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const sortedKeys = Array.from(new Set(opts.finalKeyNames.map((k) => k.trim()).filter(Boolean))).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return {
    cluster_id: normalizeClusterTargetId(opts.clusterId), namespace: opts.namespace.trim(), name: opts.name.trim(),
    secret_type: opts.secretType.trim() || 'Opaque', mode: opts.mode,
    expected_resource_version: opts.expectedResourceVersion.trim(),
    entries_sha256: await computeSecretEntriesSha256(opts.mode, opts.entries, sortedRm),
    key_names: sortedKeys, remove_keys: sortedRm,
  };
}

export const buildK8sSecretDeleteApprovalPayload = (opts: {
  clusterId?: string | null; namespace: string; name: string; secretType: string;
}): Record<string, unknown> => ({
  action: 'delete', cluster_id: normalizeClusterTargetId(opts.clusterId), kind: 'secret',
  namespace: opts.namespace.trim(), name: opts.name.trim(), secret_type: opts.secretType.trim() || 'Opaque',
});

export const buildK8sLifecycleKubeSystemApprovalPayload = (opts: {
  clusterId?: string | null; action: 'scale' | 'restart' | 'rollback' | 'trigger_cronjob';
  replicas?: number; revision?: number | null;
}): Record<string, unknown> => ({
  action: opts.action, cluster_id: normalizeClusterTargetId(opts.clusterId),
  ...(opts.replicas !== undefined ? { replicas: opts.replicas } : {}),
  ...(opts.revision !== undefined ? { revision: opts.revision } : {}),
});

export const buildK8sNodeDrainApprovalPayload = (opts: {
  clusterId?: string | null; nodeName: string; ignoreEmptyDir: boolean;
  forceDeleteStandalone: boolean; gracePeriodSecs: number | null; timeoutSecs: number;
}): Record<string, unknown> => ({
  action: 'drain', cluster_id: normalizeClusterTargetId(opts.clusterId), node: opts.nodeName.trim(),
  ignore_empty_dir: Boolean(opts.ignoreEmptyDir), force_delete_standalone: Boolean(opts.forceDeleteStandalone),
  grace_period_secs: opts.gracePeriodSecs,
  timeout_secs: clampInt(opts.timeoutSecs, MIN_K8S_DRAIN_TIMEOUT_SECS, MAX_K8S_DRAIN_TIMEOUT_SECS),
});

export async function buildHelmRepoUpdateApprovalPayload(opts: {
  repoId: string; name: string; url: string; authKind: HelmRepoAuthKind;
  username?: string | null; secret?: string | null; hasCaCert: boolean; caCertPem?: string | null;
}): Promise<Record<string, unknown>> {
  const hasSecret = opts.authKind !== HELM_REPO_AUTH_KIND.NONE && Boolean(opts.secret);
  const sec = hasSecret && opts.secret?.trim() ? opts.secret : null;
  const ca = opts.caCertPem?.trim() || null;
  return {
    repo_id: opts.repoId.trim(), name: opts.name.trim(), url: opts.url.trim().replace(/\/+$/, ''),
    auth_kind: opts.authKind, username: opts.authKind === HELM_REPO_AUTH_KIND.BASIC ? opts.username?.trim() || null : null,
    secret_changed: hasSecret, secret_sha256: sec ? await sha256HexUtf8(sec) : null,
    has_ca_cert: Boolean(opts.hasCaCert || ca), ca_cert_sha256: ca ? await sha256HexUtf8(ca) : null,
  };
}

export const buildHelmRepoDeleteApprovalPayload = (repoId: string): Record<string, unknown> => ({ repo_id: repoId.trim() });

export async function buildHelmDeployApprovalPayload(opts: {
  clusterId?: string | null; namespace: string; name: string; op: HelmDeployOp;
  chart: string; version: string; rawManifest?: string; manifestSha256?: string; valuesYaml?: string | null;
}): Promise<Record<string, unknown>> {
  const manifestHash = opts.manifestSha256?.trim() || (opts.rawManifest ? await sha256HexUtf8(opts.rawManifest) : '');
  return {
    cluster_id: cleanCid(opts.clusterId) ?? null, namespace: opts.namespace.trim() || 'default',
    name: opts.name.trim(), op: opts.op, chart: opts.chart.trim() || opts.name.trim(),
    version: opts.version.trim() || '0.0.0', manifest_sha256: manifestHash,
    values_sha256: opts.valuesYaml ? await sha256HexUtf8(opts.valuesYaml) : null,
  };
}

function buildQs(entries: Record<string, string | undefined>): string {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(entries)) {
    if (v) qs.set(k, v);
  }
  const s = qs.toString();
  return s ? `?${s}` : '';
}

// REST API Functions (1:1 Backend M4 Wave 4B Routes)
export function listK8sOpsExplorerResources(
  params: { cluster_id?: string; namespace?: string; kind?: K8sOpsExplorerKind; limit?: number } = {}, signal?: AbortSignal,
): Promise<ApiEnvelope<K8sExplorerListResponse>> {
  const q = buildQs({
    cluster_id: cleanCid(params.cluster_id),
    namespace: params.namespace && params.namespace !== 'all' ? params.namespace : undefined,
    kind: params.kind ? k8sOpsCanonicalKind(params.kind) : undefined,
    limit: params.limit !== undefined ? String(clampInt(params.limit, 1, MAX_K8S_EXPLORER_LIMIT)) : undefined,
  });
  return apiClient.request<K8sExplorerListResponse>(`/api/v1/workloads/k8s/resources${q}`, { method: 'GET', signal });
}

export async function deleteK8sOpsResource(
  kind: K8sOpsExplorerKind | string, namespace: string | null | undefined, name: string,
  opts: { clusterId?: string; secretType?: string; stepUpToken?: string; approvalRequestId?: string } = {},
): Promise<ApiEnvelope<Record<string, unknown>>> {
  const norm = normalizeK8sOpsKind(kind);
  const canonical = k8sOpsCanonicalKind(norm);
  const ns = effNs(norm, namespace);
  const cid = cleanCid(opts.clusterId);
  const isSec = norm === K8S_OPS_EXPLORER_KIND.SECRET;
  const elevated = isSec ? isElevatedK8sSecret(ns, opts.secretType) : isPrivilegedK8sResource(norm, namespace);
  return apiClient.request<Record<string, unknown>>(
    `${resPath(norm, namespace, name)}${cidQs(cid)}`,
    govOpts('DELETE', {
      stepUpToken: opts.stepUpToken,
      callOpts: { approvalRequestId: opts.approvalRequestId },
      stepUpMeta: elevated || isSec
        ? { action: isSec && !elevated ? STEP_UP_K8S_SECRET_MUTATE : STEP_UP_K8S_RESOURCE_DELETE, targetId: `${cid ?? NIL_CLUSTER_UUID}:${canonical}:${ns}:${name}`, summary: `Delete ${canonical} ${ns}/${name}` }
        : undefined,
    }),
  );
}

export const getK8sResourceYaml = (
  kind: K8sOpsExplorerKind | string, ns: string | null | undefined, name: string, clusterId?: string, signal?: AbortSignal,
): Promise<ApiEnvelope<K8sResourceYamlResponse>> =>
  apiClient.request<K8sResourceYamlResponse>(`${resPath(kind, ns, name, '/yaml')}${cidQs(clusterId)}`, { method: 'GET', signal });

export function dryRunDiffK8sResourceYaml(
  kind: K8sOpsExplorerKind | string, ns: string | null | undefined, name: string, payload: K8sYamlDryRunDiffRequest, signal?: AbortSignal,
): Promise<ApiEnvelope<K8sYamlDryRunDiffResponse>> {
  const cid = cleanCid(payload.cluster_id);
  const body: K8sYamlDryRunDiffRequest = {
    yaml: payload.yaml,
    ...(payload.expected_resource_version?.trim() ? { expected_resource_version: payload.expected_resource_version.trim() } : {}),
    ...(cid ? { cluster_id: cid } : {}),
  };
  return apiClient.request<K8sYamlDryRunDiffResponse>(resPath(kind, ns, name, '/dry-run-diff'), { method: 'POST', body: JSON.stringify(body), signal });
}

export function applyK8sResourceYaml(
  kind: K8sOpsExplorerKind | string, ns: string | null | undefined, name: string,
  payload: K8sYamlApplyRequest, stepUpToken?: string, opts: K8sOpsCallOptions = {},
): Promise<ApiEnvelope<K8sYamlApplyResponse>> {
  const canonical = k8sOpsCanonicalKind(kind);
  const seg = effNs(kind, ns);
  const cid = cleanCid(payload.cluster_id);
  const body: K8sYamlApplyRequest = { yaml: payload.yaml, expected_resource_version: payload.expected_resource_version.trim(), ...(cid ? { cluster_id: cid } : {}) };
  return apiClient.request<K8sYamlApplyResponse>(
    resPath(kind, ns, name, '/apply'),
    govOpts('POST', {
      body, stepUpToken, callOpts: opts,
      stepUpMeta: isPrivilegedK8sResource(kind, ns)
        ? { action: STEP_UP_K8S_RESOURCE_APPLY, targetId: `${cid ?? NIL_CLUSTER_UUID}:${canonical}:${seg}:${name}`, summary: `Apply YAML (${canonical} ${seg}/${name})` }
        : undefined,
    }),
  );
}

export function listK8sSecrets(
  params: { cluster_id?: string; namespace?: string; limit?: number } = {}, signal?: AbortSignal,
): Promise<ApiEnvelope<K8sSecretListResponse>> {
  const q = buildQs({
    cluster_id: cleanCid(params.cluster_id),
    namespace: params.namespace && params.namespace !== 'all' ? params.namespace.trim() : undefined,
    limit: params.limit !== undefined ? String(clampInt(params.limit, 1, MAX_K8S_EXPLORER_LIMIT)) : undefined,
  });
  return apiClient.request<K8sSecretListResponse>(`/api/v1/workloads/k8s/secrets${q}`, { method: 'GET', signal });
}

export function revealK8sSecret(
  ns: string, name: string, payload: { cluster_id?: string } = {}, stepUpToken?: string, opts: K8sOpsCallOptions = {}, signal?: AbortSignal,
): Promise<ApiEnvelope<K8sSecretRevealResponse>> {
  const cid = cleanCid(payload.cluster_id);
  return apiClient.request<K8sSecretRevealResponse>(
    `/api/v1/workloads/k8s/secrets/${enc(ns)}/${enc(name)}/reveal`,
    govOpts('POST', {
      body: cid ? { cluster_id: cid } : {}, stepUpToken, callOpts: { ...opts, signal: opts.signal ?? signal },
      stepUpMeta: { action: STEP_UP_K8S_SECRET_REVEAL, targetId: `${cid ?? NIL_CLUSTER_UUID}:${ns}:${name}`, summary: `Reveal Secret (${ns}/${name})` },
    }),
  );
}

export function updateK8sSecret(
  ns: string, name: string, payload: UpdateK8sSecretRequest, stepUpToken?: string, opts: K8sOpsCallOptions = {},
): Promise<ApiEnvelope<K8sSecretUpdateResponse>> {
  const cid = cleanCid(payload.cluster_id);
  const body: UpdateK8sSecretRequest = {
    ...(cid ? { cluster_id: cid } : {}),
    expected_resource_version: payload.expected_resource_version.trim(),
    mode: payload.mode,
    entries: (payload.entries ?? []).map((e) => ({ key: e.key.trim(), encoding: e.encoding, value: e.value })),
    remove_keys: (payload.remove_keys ?? []).map((k) => k.trim()).filter(Boolean),
  };
  return apiClient.request<K8sSecretUpdateResponse>(
    `/api/v1/workloads/k8s/secrets/${enc(ns)}/${enc(name)}`,
    govOpts('PUT', {
      body, stepUpToken, callOpts: opts,
      stepUpMeta: { action: STEP_UP_K8S_SECRET_MUTATE, targetId: `${cid ?? NIL_CLUSTER_UUID}:${ns}:${name}`, summary: `Update Secret (${ns}/${name})` },
    }),
  );
}

export const scaleK8sWorkload = (
  kind: K8sWorkloadKind | K8sOpsExplorerKind | string, ns: string, name: string,
  payload: { replicas: number; cluster_id?: string }, stepUpToken?: string, opts: K8sOpsCallOptions = {},
): Promise<ApiEnvelope<K8sWorkloadScaleResponse>> => {
  const cid = cleanCid(payload.cluster_id);
  return apiClient.request<K8sWorkloadScaleResponse>(wlPath(kind, ns, name, '/scale'), govOpts('POST', { body: { replicas: clampInt(payload.replicas, 0, MAX_K8S_REPLICAS), ...(cid ? { cluster_id: cid } : {}) }, stepUpToken, callOpts: opts }));
};
export const restartK8sWorkload = (
  kind: K8sWorkloadKind | K8sOpsExplorerKind | string, ns: string, name: string,
  payload: { cluster_id?: string } = {}, stepUpToken?: string, opts: K8sOpsCallOptions = {},
): Promise<ApiEnvelope<K8sWorkloadRestartResponse>> => {
  const cid = cleanCid(payload.cluster_id);
  return apiClient.request<K8sWorkloadRestartResponse>(wlPath(kind, ns, name, '/restart'), govOpts('POST', { body: cid ? { cluster_id: cid } : {}, stepUpToken, callOpts: opts }));
};
export const listK8sWorkloadRevisions = (
  kind: K8sWorkloadKind | K8sOpsExplorerKind | string, ns: string, name: string, clusterId?: string, signal?: AbortSignal,
): Promise<ApiEnvelope<K8sWorkloadRevisionsResponse>> =>
  apiClient.request<K8sWorkloadRevisionsResponse>(`${wlPath(kind, ns, name, '/revisions')}${cidQs(clusterId)}`, { method: 'GET', signal });
export const rollbackK8sWorkload = (
  kind: K8sWorkloadKind | K8sOpsExplorerKind | string, ns: string, name: string,
  payload: { revision?: number; cluster_id?: string } = {}, stepUpToken?: string, opts: K8sOpsCallOptions = {},
): Promise<ApiEnvelope<K8sWorkloadRollbackResponse>> => {
  const cid = cleanCid(payload.cluster_id);
  return apiClient.request<K8sWorkloadRollbackResponse>(wlPath(kind, ns, name, '/rollback'), govOpts('POST', { body: { ...(payload.revision !== undefined ? { revision: payload.revision } : {}), ...(cid ? { cluster_id: cid } : {}) }, stepUpToken, callOpts: opts }));
};
export const triggerK8sCronJob = (
  ns: string, name: string, payload: { cluster_id?: string } = {}, stepUpToken?: string, opts: K8sOpsCallOptions = {},
): Promise<ApiEnvelope<TriggerCronJobResponse>> => {
  const cid = cleanCid(payload.cluster_id);
  return apiClient.request<TriggerCronJobResponse>(`/api/v1/workloads/k8s/cronjobs/${enc(ns)}/${enc(name)}/trigger`, govOpts('POST', { body: cid ? { cluster_id: cid } : {}, stepUpToken, callOpts: opts }));
};

export function drainK8sNode(
  nodeName: string, payload: K8sDrainNodeRequest = {}, stepUpToken?: string, opts: K8sOpsCallOptions = {},
): Promise<ApiEnvelope<K8sNodeDrainResponse>> {
  const cid = cleanCid(payload.cluster_id);
  const dryRun = Boolean(payload.dry_run);
  const body: K8sDrainNodeRequest = {
    ...(cid ? { cluster_id: cid } : {}), dry_run: dryRun,
    ignore_empty_dir: Boolean(payload.ignore_empty_dir), force_delete_standalone: Boolean(payload.force_delete_standalone),
    ...(payload.grace_period_secs !== undefined && payload.grace_period_secs !== null
      ? { grace_period_secs: clampInt(payload.grace_period_secs, 0, MAX_K8S_DRAIN_GRACE_PERIOD_SECS) }
      : {}),
    timeout_secs: clampInt(payload.timeout_secs ?? DEFAULT_K8S_DRAIN_TIMEOUT_SECS, MIN_K8S_DRAIN_TIMEOUT_SECS, MAX_K8S_DRAIN_TIMEOUT_SECS),
  };
  return apiClient.request<K8sNodeDrainResponse>(
    `/api/v1/workloads/k8s/nodes/${enc(nodeName.trim())}/drain`,
    govOpts('POST', {
      body, stepUpToken: dryRun ? undefined : stepUpToken, callOpts: dryRun ? { signal: opts.signal } : opts,
      stepUpMeta: dryRun ? undefined : { action: ACTION_HOST_DRAIN, targetId: nodeName.trim(), summary: `Drain Kubernetes Node (${nodeName.trim()})` },
    }),
  );
}

export function listHelmRepos(params: { cursor?: string; limit?: number } = {}, signal?: AbortSignal): Promise<ApiEnvelope<HelmRepoDto[]>> {
  const q = buildQs({ cursor: params.cursor, limit: params.limit !== undefined ? String(clampInt(params.limit, 1, 100)) : undefined });
  return apiClient.request<HelmRepoDto[]>(`/api/v1/workloads/helm/repos${q}`, { method: 'GET', signal });
}

function buildHelmRepoBody<T extends Partial<CreateHelmRepoRequest> & { clear_ca_cert?: boolean }>(payload: T): Partial<T> {
  return {
    ...(payload.name?.trim() ? { name: payload.name.trim() } : {}),
    ...(payload.url?.trim() ? { url: payload.url.trim() } : {}),
    ...(payload.auth_kind ? { auth_kind: payload.auth_kind } : {}),
    ...(payload.auth_kind === HELM_REPO_AUTH_KIND.BASIC && payload.username?.trim() ? { username: payload.username.trim() } : {}),
    ...(payload.auth_kind !== HELM_REPO_AUTH_KIND.NONE && payload.secret ? { secret: payload.secret } : {}),
    ...(payload.ca_cert_pem?.trim() ? { ca_cert_pem: payload.ca_cert_pem.trim() } : {}),
    ...(payload.clear_ca_cert ? { clear_ca_cert: true } : {}),
  } as Partial<T>;
}

export const createHelmRepo = (payload: CreateHelmRepoRequest, stepUpToken?: string, opts: K8sOpsCallOptions = {}): Promise<ApiEnvelope<HelmRepoDto>> =>
  apiClient.request<HelmRepoDto>('/api/v1/workloads/helm/repos', govOpts('POST', { body: buildHelmRepoBody(payload), stepUpToken, callOpts: opts }));

export function updateHelmRepo(id: string, payload: UpdateHelmRepoRequest, stepUpToken?: string, opts: K8sOpsCallOptions = {}): Promise<ApiEnvelope<HelmRepoDto>> {
  const cleanId = id.trim();
  return apiClient.request<HelmRepoDto>(
    `/api/v1/workloads/helm/repos/${enc(cleanId)}`,
    govOpts('PUT', {
      body: buildHelmRepoBody(payload), stepUpToken, callOpts: opts,
      stepUpMeta: { action: STEP_UP_HELM_REPO_MUTATE, targetId: cleanId, summary: `Update Helm Repository (${payload.name?.trim() || cleanId})` },
    }),
  );
}

export function deleteHelmRepo(id: string, payload: K8sOpsCallOptions = {}, stepUpToken?: string): Promise<ApiEnvelope<{ deleted: boolean; id: string }>> {
  const cleanId = id.trim();
  return apiClient.request<{ deleted: boolean; id: string }>(
    `/api/v1/workloads/helm/repos/${enc(cleanId)}`,
    govOpts('DELETE', { stepUpToken, callOpts: payload, stepUpMeta: { action: STEP_UP_HELM_REPO_DELETE, targetId: cleanId, summary: `Delete Helm Repository (${cleanId})` } }),
  );
}

export const syncHelmRepo = (id: string, signal?: AbortSignal): Promise<ApiEnvelope<HelmRepoSyncResponse>> =>
  apiClient.request<HelmRepoSyncResponse>(`/api/v1/workloads/helm/repos/${enc(id.trim())}/sync`, { method: 'POST', signal });

export function listHelmRepoCharts(id: string, params: { q?: string; limit?: number } = {}, signal?: AbortSignal): Promise<ApiEnvelope<HelmRepoChartsResponse>> {
  const q = buildQs({ q: params.q?.trim() || undefined, limit: params.limit !== undefined ? String(clampInt(params.limit, 1, 100)) : undefined });
  return apiClient.request<HelmRepoChartsResponse>(`/api/v1/workloads/helm/repos/${enc(id.trim())}/charts${q}`, { method: 'GET', signal });
}

export const inspectHelmRepoChart = (id: string, chart: string, version: string, signal?: AbortSignal): Promise<ApiEnvelope<HelmChartInspectResponse>> =>
  apiClient.request<HelmChartInspectResponse>(`/api/v1/workloads/helm/repos/${enc(id.trim())}/charts/${enc(chart.trim())}/${enc(version.trim())}`, { method: 'GET', signal });

function buildHelmMutateBody(payload: HelmReleaseUpgradeRequest): HelmReleaseUpgradeRequest {
  const cid = cleanCid(payload.cluster_id);
  return {
    ...(cid ? { cluster_id: cid } : {}),
    ...(payload.repo_id?.trim() ? { repo_id: payload.repo_id.trim() } : {}),
    ...(payload.chart?.trim() ? { chart: payload.chart.trim() } : {}),
    ...(payload.version?.trim() ? { version: payload.version.trim() } : {}),
    ...(payload.values_yaml?.trim() ? { values_yaml: payload.values_yaml } : {}),
    ...(payload.rendered_manifest?.trim() ? { rendered_manifest: payload.rendered_manifest } : {}),
    ...(payload.description?.trim() ? { description: payload.description.trim() } : {}),
    dry_run: Boolean(payload.dry_run),
  };
}

function submitHelmDeploy(
  path: string, ns: string, name: string, body: HelmReleaseInstallRequest | HelmReleaseUpgradeRequest,
  stepUpAction: string, label: string, stepUpToken?: string, opts: K8sOpsCallOptions = {},
): Promise<ApiEnvelope<HelmDeployResponse>> {
  const dryRun = Boolean(body.dry_run);
  return apiClient.request<HelmDeployResponse>(
    path,
    govOpts('POST', {
      body, stepUpToken: dryRun ? undefined : stepUpToken, callOpts: dryRun ? { signal: opts.signal } : opts,
      stepUpMeta: dryRun ? undefined : { action: stepUpAction, targetId: `${normalizeClusterTargetId(body.cluster_id)}:${ns}:${name}`, summary: `${label} Helm Release (${ns}/${name})` },
    }),
  );
}

export function installHelmRelease(payload: HelmReleaseInstallRequest, stepUpToken?: string, opts: K8sOpsCallOptions = {}): Promise<ApiEnvelope<HelmDeployResponse>> {
  const ns = payload.namespace?.trim() || 'default';
  const name = payload.name.trim();
  return submitHelmDeploy('/api/v1/workloads/helm/releases/install', ns, name, { name, namespace: ns, ...buildHelmMutateBody(payload) }, STEP_UP_HELM_INSTALL, 'Install', stepUpToken, opts);
}

export function upgradeHelmRelease(ns: string, name: string, payload: HelmReleaseUpgradeRequest, stepUpToken?: string, opts: K8sOpsCallOptions = {}): Promise<ApiEnvelope<HelmDeployResponse>> {
  const cleanNs = ns.trim();
  const cleanName = name.trim();
  return submitHelmDeploy(`/api/v1/workloads/helm/releases/${enc(cleanNs)}/${enc(cleanName)}/upgrade`, cleanNs, cleanName, buildHelmMutateBody(payload), STEP_UP_HELM_UPGRADE, 'Upgrade', stepUpToken, opts);
}
