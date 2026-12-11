import {
  buildApprovalHelper,
  type ApprovalHelperBundle,
} from '@/api/approvals';
import { apiClient, type ApiEnvelope } from '@/api/client';
import { sanitizeStepUpToken } from '@/api/dockerOps';
import { sha256HexBytes } from '@/api/hostFiles';

export const NIL_CLUSTER_UUID = '00000000-0000-0000-0000-000000000000';
export const MAX_K8S_MULTI_DOCS = 16;
export const MAX_K8S_MANIFEST_BYTES = 262_144;

const CLUSTER_SCOPED_KINDS = new Set([
  'clusterrole',
  'clusterrolebinding',
  'namespace',
  'customresourcedefinition',
]);

export interface K8sManifestDiffDocDto {
  kind: string;
  api_version: string;
  namespace: string | null;
  name: string;
  cluster_scoped: boolean;
  action: 'create' | 'update' | 'configure' | 'unchanged' | string;
  changed: boolean;
  before: Record<string, unknown> | null;
  after: Record<string, unknown>;
}

export interface K8sDiffResponse {
  documents: K8sManifestDiffDocDto[];
  has_privileged_namespace_or_cluster_scope: boolean;
}

export interface K8sAppliedDocDto {
  kind: string;
  namespace: string | null;
  name: string;
  cluster_scoped: boolean;
  action: string;
}

export interface K8sApplyResponse {
  applied: boolean;
  applied_count: number;
  has_privileged_namespace_or_cluster_scope: boolean;
  results: K8sAppliedDocDto[];
}

export interface HelmManifestResourceDto {
  kind: string;
  api_version: string;
  namespace: string | null;
  name: string;
}

export interface HelmReleaseSummaryDto {
  name: string;
  namespace: string;
  revision: number;
  status: string;
  chart: string;
  chart_version: string;
  app_version: string | null;
  updated_at: string | null;
  description: string | null;
}

export interface HelmRevisionDto {
  revision: number;
  status: string;
  chart_version: string;
  app_version: string | null;
  updated_at: string | null;
  description: string | null;
}

export interface HelmReleaseDetailDto {
  release: HelmReleaseSummaryDto;
  notes: string | null;
  values: Record<string, unknown>;
  values_yaml?: string;
  resources: HelmManifestResourceDto[];
  manifest: string;
  history: HelmRevisionDto[];
}

export interface HelmRevisionDiffDto {
  namespace: string;
  name: string;
  current_revision: number;
  target_revision: number;
  changed: boolean;
  current_manifest: string;
  target_manifest: string;
  current_values: Record<string, unknown>;
  target_values: Record<string, unknown>;
}

export interface HelmRollbackResponse {
  rolled_back: boolean;
  namespace: string;
  name: string;
  target_revision: number;
  new_revision: number;
  applied_resources: number;
}

export interface HelmUninstallResponse {
  uninstalled: boolean;
  namespace: string;
  name: string;
  keep_history: boolean;
  deleted_resources: number;
}

export interface K8sTopologyNodeDto {
  id: string;
  kind: 'Ingress' | 'Service' | 'Deployment' | 'Pod' | string;
  name: string;
  namespace: string;
  status: string;
  labels: Record<string, string>;
}

export interface K8sTopologyEdgeDto {
  source: string;
  target: string;
  kind: 'routes_to' | 'selects' | 'owns' | 'endpoints_to' | string;
  label: string | null;
}

export interface K8sTopologyDagDto {
  nodes: K8sTopologyNodeDto[];
  edges: K8sTopologyEdgeDto[];
}

export interface K8sRbacRuleDto {
  apiGroups?: string[];
  resources?: string[];
  resourceNames?: string[];
  nonResourceURLs?: string[];
  verbs?: string[];
}

export interface K8sRbacRoleSummaryDto {
  kind: string;
  name: string;
  namespace: string | null;
  rules_count: number;
  rules: K8sRbacRuleDto[];
}

export interface K8sRbacSubjectDto {
  kind?: string;
  name?: string;
  namespace?: string;
  apiGroup?: string;
}

export interface K8sRbacRoleRefDto {
  apiGroup?: string;
  kind?: string;
  name?: string;
}

export interface K8sRbacBindingSummaryDto {
  kind: string;
  name: string;
  namespace: string | null;
  role_ref: K8sRbacRoleRefDto | null;
  subjects: K8sRbacSubjectDto[];
}

export interface K8sServiceAccountSummaryDto {
  name: string;
  namespace: string;
}

export interface K8sRbacInspectDto {
  service_accounts: K8sServiceAccountSummaryDto[];
  roles: K8sRbacRoleSummaryDto[];
  role_bindings: K8sRbacBindingSummaryDto[];
  cluster_roles: K8sRbacRoleSummaryDto[];
  cluster_role_bindings: K8sRbacBindingSummaryDto[];
}

export interface K8sRbacCheckRequest {
  cluster_id?: string;
  namespace?: string;
  verb: string;
  resource: string;
  group?: string;
  subresource?: string;
  name?: string;
  service_account?: string;
  user?: string;
  groups?: string[];
}

export interface K8sRbacCheckResponseDto {
  allowed: boolean;
  denied: boolean;
  reason: string | null;
  evaluation_error: string | null;
  subject: string;
}

export function normalizeClusterTargetId(clusterId?: string | null): string {
  const clean = clusterId && clusterId !== 'all' ? clusterId.trim() : '';
  return clean || NIL_CLUSTER_UUID;
}

function unquoteYamlScalar(raw: string): string {
  const t = raw.trim();
  if ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'"))) {
    return t.slice(1, -1).trim();
  }
  return t;
}

/** Client-side pre-check matching `k8s_ops::resolve_k8s_manifest_doc` privileged scope heuristic. */
export function detectPrivilegedK8sYaml(rawManifest: string, defaultNamespace?: string): boolean {
  const trimmed = rawManifest.trim();
  if (!trimmed) return false;
  const fallbackNs = (defaultNamespace && defaultNamespace !== 'all' ? defaultNamespace : 'default')
    .trim()
    .toLowerCase();

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      const docs = Array.isArray(parsed) ? parsed : [parsed];
      return docs.some((doc) => {
        if (!doc || typeof doc !== 'object') return false;
        const obj = doc as Record<string, unknown>;
        const kind = typeof obj.kind === 'string' ? obj.kind.trim().toLowerCase() : '';
        if (CLUSTER_SCOPED_KINDS.has(kind)) return true;
        const meta = obj.metadata as Record<string, unknown> | undefined;
        const ns = typeof meta?.namespace === 'string' ? meta.namespace.trim().toLowerCase() : fallbackNs;
        return ns === 'kube-system';
      });
    } catch {
      return false;
    }
  }

  const chunks = trimmed.split(/^\s*---\s*$/m).filter((c) => c.trim().length > 0);
  for (const chunk of chunks) {
    let kind = '';
    let docNs: string | null = null;
    let inMetadata = false;
    let metaIndent = -1;
    for (const line of chunk.split(/\r?\n/)) {
      const clean = line.replace(/\s+#.*$/, '');
      if (!clean.trim()) continue;
      const indent = clean.search(/\S/);
      const content = clean.trim();
      if (indent === 0 && content.startsWith('kind:')) {
        kind = unquoteYamlScalar(content.slice(5)).toLowerCase();
      } else if (content === 'metadata:') {
        inMetadata = true;
        metaIndent = indent;
      } else if (inMetadata && indent <= metaIndent) {
        inMetadata = false;
      } else if (inMetadata && content.startsWith('namespace:')) {
        docNs = unquoteYamlScalar(content.slice(10)).toLowerCase();
      }
    }
    if (CLUSTER_SCOPED_KINDS.has(kind)) return true;
    if ((docNs ?? fallbackNs) === 'kube-system') return true;
  }
  return false;
}

export function buildK8sApplyApprovalHelper(opts: {
  cluster_id?: string | null;
  manifest: string;
  namespace?: string | null;
}): ApprovalHelperBundle {
  const cleanCid = opts.cluster_id && opts.cluster_id !== 'all' ? opts.cluster_id.trim() : '';
  const targetCid = normalizeClusterTargetId(cleanCid);
  const explicitNs = opts.namespace && opts.namespace !== 'all' ? opts.namespace.trim() : '';
  const payload: Record<string, unknown> = {
    action: 'apply',
    cluster_id: cleanCid || null,
    manifest: opts.manifest,
    ...(explicitNs ? { namespace: explicitNs } : {}),
  };
  return buildApprovalHelper('k8s.kube_system.mutate', targetCid, payload);
}

export function buildHelmRollbackApprovalHelper(opts: {
  cluster_id?: string | null;
  namespace: string;
  name: string;
  target_revision: number;
}): ApprovalHelperBundle {
  const cleanCid = opts.cluster_id && opts.cluster_id !== 'all' ? opts.cluster_id.trim() : '';
  const targetCid = normalizeClusterTargetId(cleanCid);
  const ns = opts.namespace.trim();
  const relName = opts.name.trim();
  return buildApprovalHelper('helm.rollback', `${targetCid}:${ns}:${relName}`, {
    cluster_id: cleanCid || null,
    namespace: ns,
    name: relName,
    target_revision: opts.target_revision,
  });
}

export function buildHelmUninstallApprovalHelper(opts: {
  cluster_id?: string | null;
  namespace: string;
  name: string;
  keep_history: boolean;
}): ApprovalHelperBundle {
  const cleanCid = opts.cluster_id && opts.cluster_id !== 'all' ? opts.cluster_id.trim() : '';
  const targetCid = normalizeClusterTargetId(cleanCid);
  const ns = opts.namespace.trim();
  const relName = opts.name.trim();
  return buildApprovalHelper('helm.uninstall', `${targetCid}:${ns}:${relName}`, {
    cluster_id: cleanCid || null,
    namespace: ns,
    name: relName,
    keep_history: opts.keep_history,
  });
}

export async function diffK8sManifest(
  payload: { manifest: string; namespace?: string; cluster_id?: string },
  signal?: AbortSignal,
): Promise<ApiEnvelope<K8sDiffResponse>> {
  const body: { manifest: string; namespace?: string; cluster_id?: string } = {
    manifest: payload.manifest,
  };
  if (payload.namespace?.trim() && payload.namespace !== 'all') {
    body.namespace = payload.namespace.trim();
  }
  if (payload.cluster_id?.trim() && payload.cluster_id !== 'all') {
    body.cluster_id = payload.cluster_id.trim();
  }
  return apiClient.request<K8sDiffResponse>('/api/v1/workloads/k8s/diff', {
    method: 'POST',
    body: JSON.stringify(body),
    signal,
  });
}

export async function applyK8sManifest(
  payload: { manifest: string; namespace?: string; cluster_id?: string },
  stepUpToken?: string,
  approvalRequestId?: string,
): Promise<ApiEnvelope<K8sApplyResponse>> {
  const body: { manifest: string; namespace?: string; cluster_id?: string } = {
    manifest: payload.manifest,
  };
  if (payload.namespace?.trim() && payload.namespace !== 'all') {
    body.namespace = payload.namespace.trim();
  }
  if (payload.cluster_id?.trim() && payload.cluster_id !== 'all') {
    body.cluster_id = payload.cluster_id.trim();
  }
  const targetCid = normalizeClusterTargetId(body.cluster_id);
  return apiClient.request<K8sApplyResponse>('/api/v1/workloads/k8s/apply', {
    method: 'POST',
    body: JSON.stringify(body),
    stepUpToken,
    approvalRequestId,
    stepUpAction: 'k8s.kube_system_mutate',
    stepUpTargetId: targetCid,
    stepUpSummary: 'Apply Privileged / Cluster-Scoped Kubernetes Manifest',
  });
}

export async function listHelmReleases(
  filter: { cluster_id?: string; namespace?: string } = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<{ releases: HelmReleaseSummaryDto[] }>> {
  const params = new URLSearchParams();
  if (filter.cluster_id && filter.cluster_id !== 'all') {
    params.set('cluster_id', filter.cluster_id);
  }
  if (filter.namespace && filter.namespace !== 'all') {
    params.set('namespace', filter.namespace.trim());
  }
  const qs = params.toString();
  return apiClient.request<{ releases: HelmReleaseSummaryDto[] }>(
    `/api/v1/workloads/helm/releases${qs ? `?${qs}` : ''}`,
    { method: 'GET', signal },
  );
}

const YAML_SPECIAL_SCALAR_RE =
  /^(?:true|false|yes|no|on|off|null|~|[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?|0x[0-9a-fA-F]+|0o[0-7]+)$/i;
const YAML_UNSAFE_CHARS_RE = /[:#[\]{}&*!|>'"%@`\r\n\t]|^\s|\s$|^[-?]\s/;
const MASKED_YAML_VALUE_RE = /(?:^|:\s+|-\s+)(?:["']\*{3}["']|\*{3})(?:\s*(?:#.*)?$)/m;
const MAX_YAML_FORMAT_DEPTH = 16;

function formatYamlScalar(value: unknown): string {
  if (value === null || value === undefined) return 'null';
  if (typeof value === 'boolean') return String(value);
  if (typeof value === 'number') {
    return Number.isFinite(value) ? String(value) : 'null';
  }
  const str = String(value);
  if (!str || YAML_SPECIAL_SCALAR_RE.test(str) || YAML_UNSAFE_CHARS_RE.test(str)) {
    return JSON.stringify(str);
  }
  return str;
}

function formatYamlKey(key: string): string {
  return /^[A-Za-z0-9_.-]+$/.test(key) && !YAML_SPECIAL_SCALAR_RE.test(key)
    ? key
    : JSON.stringify(key);
}

function renderYamlNode(value: unknown, indent: number, depth: number): string {
  const pad = ' '.repeat(indent);
  if (depth >= MAX_YAML_FORMAT_DEPTH) return `${pad}${JSON.stringify(value) ?? 'null'}`;
  if (Array.isArray(value)) {
    if (value.length === 0) return `${pad}[]`;
    return value
      .map((item) => {
        if (item !== null && typeof item === 'object') {
          if (Array.isArray(item)) {
            return item.length === 0
              ? `${pad}- []`
              : `${pad}-\n${renderYamlNode(item, indent + 2, depth + 1)}`;
          }
          const entries = Object.entries(item as Record<string, unknown>);
          if (entries.length === 0) return `${pad}- {}`;
          const rendered = renderYamlNode(item, indent + 2, depth + 1);
          return `${pad}- ${rendered.slice(indent + 2)}`;
        }
        return `${pad}- ${formatYamlScalar(item)}`;
      })
      .join('\n');
  }
  if (value !== null && typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>);
    if (entries.length === 0) return `${pad}{}`;
    return entries
      .map(([k, v]) => {
        const keyStr = formatYamlKey(k);
        if (v !== null && typeof v === 'object') {
          if (Array.isArray(v) && v.length === 0) return `${pad}${keyStr}: []`;
          if (!Array.isArray(v) && Object.keys(v as Record<string, unknown>).length === 0) {
            return `${pad}${keyStr}: {}`;
          }
          return `${pad}${keyStr}:\n${renderYamlNode(v, indent + 2, depth + 1)}`;
        }
        return `${pad}${keyStr}: ${formatYamlScalar(v)}`;
      })
      .join('\n');
  }
  return `${pad}${formatYamlScalar(value)}`;
}

export function formatHelmValuesAsYaml(values: Record<string, unknown> | null | undefined): string {
  if (!values || typeof values !== 'object' || Object.keys(values).length === 0) {
    return '';
  }
  return `${renderYamlNode(values, 0, 0)}\n`;
}

export function detectMaskedHelmValuesYaml(rawYaml: string): boolean {
  if (!rawYaml.trim()) return false;
  return MASKED_YAML_VALUE_RE.test(rawYaml);
}

export async function getHelmRelease(
  namespace: string,
  name: string,
  clusterId?: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<HelmReleaseDetailDto>> {
  const params = new URLSearchParams();
  if (clusterId && clusterId !== 'all') params.set('cluster_id', clusterId);
  const qs = params.toString();
  return apiClient.request<HelmReleaseDetailDto>(
    `/api/v1/workloads/helm/releases/${encodeURIComponent(namespace)}/${encodeURIComponent(name)}${qs ? `?${qs}` : ''}`,
    { method: 'GET', signal },
  );
}

export const inspectHelmRelease = getHelmRelease;

export async function diffHelmRelease(
  namespace: string,
  name: string,
  revision: number,
  clusterId?: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<HelmRevisionDiffDto>> {
  const body: { cluster_id?: string; revision: number } = { revision };
  if (clusterId && clusterId !== 'all') body.cluster_id = clusterId;
  return apiClient.request<HelmRevisionDiffDto>(
    `/api/v1/workloads/helm/releases/${encodeURIComponent(namespace)}/${encodeURIComponent(name)}/diff`,
    { method: 'POST', body: JSON.stringify(body), signal },
  );
}

export async function rollbackHelmRelease(
  namespace: string,
  name: string,
  targetRevision: number,
  opts: { clusterId?: string; stepUpToken?: string; approvalRequestId?: string } = {},
): Promise<ApiEnvelope<HelmRollbackResponse>> {
  const cleanCid = opts.clusterId && opts.clusterId !== 'all' ? opts.clusterId : undefined;
  const body: { cluster_id?: string; target_revision: number } = {
    ...(cleanCid ? { cluster_id: cleanCid } : {}),
    target_revision: targetRevision,
  };
  const targetCid = normalizeClusterTargetId(cleanCid);
  return apiClient.request<HelmRollbackResponse>(
    `/api/v1/workloads/helm/releases/${encodeURIComponent(namespace)}/${encodeURIComponent(name)}/rollback`,
    {
      method: 'POST',
      body: JSON.stringify(body),
      stepUpToken: opts.stepUpToken,
      approvalRequestId: opts.approvalRequestId,
      stepUpAction: 'helm.rollback',
      stepUpTargetId: `${targetCid}:${namespace}:${name}`,
      stepUpSummary: `Rollback Helm Release (${namespace}/${name} → v${targetRevision})`,
    },
  );
}

export async function uninstallHelmRelease(
  namespace: string,
  name: string,
  opts: {
    clusterId?: string;
    keepHistory?: boolean;
    stepUpToken?: string;
    approvalRequestId?: string;
  } = {},
): Promise<ApiEnvelope<HelmUninstallResponse>> {
  const cleanCid = opts.clusterId && opts.clusterId !== 'all' ? opts.clusterId : undefined;
  const keepHistory = Boolean(opts.keepHistory);
  const params = new URLSearchParams({ keep_history: keepHistory ? 'true' : 'false' });
  if (cleanCid) params.set('cluster_id', cleanCid);
  const targetCid = normalizeClusterTargetId(cleanCid);
  return apiClient.request<HelmUninstallResponse>(
    `/api/v1/workloads/helm/releases/${encodeURIComponent(namespace)}/${encodeURIComponent(name)}?${params.toString()}`,
    {
      method: 'DELETE',
      stepUpToken: opts.stepUpToken,
      approvalRequestId: opts.approvalRequestId,
      stepUpAction: 'helm.uninstall',
      stepUpTargetId: `${targetCid}:${namespace}:${name}`,
      stepUpSummary: `Uninstall Helm Release (${namespace}/${name})`,
    },
  );
}

export async function getK8sTopology(
  filter: { cluster_id?: string; namespace?: string } = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<K8sTopologyDagDto>> {
  const params = new URLSearchParams();
  if (filter.cluster_id && filter.cluster_id !== 'all') {
    params.set('cluster_id', filter.cluster_id);
  }
  if (filter.namespace && filter.namespace !== 'all') {
    params.set('namespace', filter.namespace.trim());
  }
  const qs = params.toString();
  return apiClient.request<K8sTopologyDagDto>(
    `/api/v1/workloads/k8s/topology${qs ? `?${qs}` : ''}`,
    { method: 'GET', signal },
  );
}

export async function getK8sRbac(
  filter: { cluster_id?: string; namespace?: string } = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<K8sRbacInspectDto>> {
  const params = new URLSearchParams();
  if (filter.cluster_id && filter.cluster_id !== 'all') {
    params.set('cluster_id', filter.cluster_id);
  }
  if (filter.namespace && filter.namespace !== 'all') {
    params.set('namespace', filter.namespace.trim());
  }
  const qs = params.toString();
  return apiClient.request<K8sRbacInspectDto>(
    `/api/v1/workloads/k8s/rbac${qs ? `?${qs}` : ''}`,
    { method: 'GET', signal },
  );
}

export async function checkK8sRbacSar(
  payload: K8sRbacCheckRequest,
  signal?: AbortSignal,
): Promise<ApiEnvelope<K8sRbacCheckResponseDto>> {
  const body: K8sRbacCheckRequest = {
    verb: payload.verb.trim(),
    resource: payload.resource.trim(),
  };
  if (payload.cluster_id && payload.cluster_id !== 'all') body.cluster_id = payload.cluster_id;
  if (payload.namespace?.trim() && payload.namespace !== 'all') {
    body.namespace = payload.namespace.trim();
  }
  if (payload.group?.trim()) body.group = payload.group.trim();
  if (payload.subresource?.trim()) body.subresource = payload.subresource.trim();
  if (payload.name?.trim()) body.name = payload.name.trim();
  if (payload.service_account?.trim()) {
    body.service_account = payload.service_account.trim();
  } else if (payload.user?.trim()) {
    body.user = payload.user.trim();
  }
  if (payload.groups && payload.groups.length > 0) {
    body.groups = payload.groups.map((g) => g.trim()).filter(Boolean);
  }
  return apiClient.request<K8sRbacCheckResponseDto>('/api/v1/workloads/k8s/rbac/check', {
    method: 'POST',
    body: JSON.stringify(body),
    signal,
  });
}

export const ACTION_K8S_CONFIGMAP_UPDATE = 'k8s.configmap.update';
export const ACTION_K8S_KUBE_SYSTEM_MUTATE = 'k8s.kube_system_mutate';

export const CONFIGMAP_UPDATE_MODE = {
  REPLACE: 'replace',
  MERGE: 'merge',
} as const;
export type ConfigMapUpdateMode =
  (typeof CONFIGMAP_UPDATE_MODE)[keyof typeof CONFIGMAP_UPDATE_MODE];

export interface K8sConfigMapDto {
  name: string;
  namespace: string;
  resource_version?: string | null;
  immutable?: boolean;
  data: Record<string, string>;
  binary_data_keys?: string[];
  keys_count?: number;
  labels?: Record<string, string>;
  created_at?: string | null;
}

export interface UpdateK8sConfigMapRequest {
  data: Record<string, string>;
  expected_resource_version?: string | null;
  mode?: ConfigMapUpdateMode;
  remove_keys?: string[];
}

const configMapUtf8Encoder = new TextEncoder();

export async function computeConfigMapDataSha256(
  data: Record<string, string>,
): Promise<string | null> {
  const sortedKeys = Object.keys(data).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  let canonical = '';
  for (const key of sortedKeys) {
    const val = data[key] ?? '';
    const keyBytes = configMapUtf8Encoder.encode(key).byteLength;
    const valBytes = configMapUtf8Encoder.encode(val).byteLength;
    canonical += `${keyBytes}:${key}=${valBytes}:${val}\n`;
  }
  return sha256HexBytes(canonical);
}

export function buildK8sConfigMapApprovalPayload(opts: {
  clusterId: string;
  namespace: string;
  name: string;
  mode?: ConfigMapUpdateMode;
  keys: string[];
  removeKeys?: string[];
  dataSha256: string;
}): Record<string, unknown> {
  const sortedKeys = [...opts.keys].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const sortedRemoveKeys = [...(opts.removeKeys ?? [])].sort((a, b) =>
    a < b ? -1 : a > b ? 1 : 0,
  );
  return {
    action: 'update_configmap',
    cluster_id: opts.clusterId.trim(),
    namespace: opts.namespace.trim(),
    name: opts.name.trim(),
    mode: opts.mode ?? CONFIGMAP_UPDATE_MODE.REPLACE,
    keys: sortedKeys,
    remove_keys: sortedRemoveKeys,
    data_sha256: opts.dataSha256,
  };
}

export async function listK8sConfigMaps(
  clusterId: string,
  namespace: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<{ configmaps: K8sConfigMapDto[] }>> {
  const cid = encodeURIComponent(clusterId.trim());
  const ns = encodeURIComponent(namespace.trim() || 'default');
  const res = await apiClient.request<
    { configmaps?: K8sConfigMapDto[]; items?: K8sConfigMapDto[] } | K8sConfigMapDto[]
  >(`/api/v1/workloads/k8s/clusters/${cid}/namespaces/${ns}/configmaps`, {
    method: 'GET',
    signal,
  });
  const raw = res.data;
  const list = Array.isArray(raw)
    ? raw
    : Array.isArray(raw?.configmaps)
      ? raw.configmaps
      : Array.isArray(raw?.items)
        ? raw.items
        : [];
  return { ...res, data: { configmaps: list } };
}

export async function updateK8sConfigMap(
  clusterId: string,
  namespace: string,
  name: string,
  payload: UpdateK8sConfigMapRequest,
  opts?: { stepUpToken?: string; approvalRequestId?: string; signal?: AbortSignal },
): Promise<ApiEnvelope<K8sConfigMapDto>> {
  const cleanCid = clusterId.trim();
  const cleanNs = namespace.trim() || 'default';
  const cleanName = name.trim();
  const body: UpdateK8sConfigMapRequest = {
    data: payload.data,
    ...(payload.expected_resource_version?.trim()
      ? { expected_resource_version: payload.expected_resource_version.trim() }
      : {}),
    ...(payload.mode ? { mode: payload.mode } : {}),
    ...(payload.remove_keys && payload.remove_keys.length > 0
      ? { remove_keys: payload.remove_keys }
      : {}),
  };
  const cleanStepUp = sanitizeStepUpToken(opts?.stepUpToken);
  return apiClient.request<K8sConfigMapDto>(
    `/api/v1/workloads/k8s/clusters/${encodeURIComponent(cleanCid)}/namespaces/${encodeURIComponent(cleanNs)}/configmaps/${encodeURIComponent(cleanName)}`,
    {
      method: 'PUT',
      body: JSON.stringify(body),
      signal: opts?.signal,
      ...(cleanStepUp ? { stepUpToken: cleanStepUp } : {}),
      approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
      stepUpAction: ACTION_K8S_CONFIGMAP_UPDATE,
      stepUpTargetId: `${cleanCid}:${cleanNs}:${cleanName}`,
      stepUpSummary: `Update ConfigMap (${cleanNs}/${cleanName})`,
    },
  );
}
