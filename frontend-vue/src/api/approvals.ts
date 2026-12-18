import { ApiError, apiClient, type ApiEnvelope } from '@/api/client';

export const APPROVAL_UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function isFourEyesApprovalRequiredError(err: unknown): boolean {
  if (!(err instanceof ApiError)) return false;
  if (err.code === 'APPROVAL_REQUIRED') return true;
  const msg = err.message.toLowerCase();
  return (
    (err.status === 403 || err.status === 409) &&
    (msg.includes('4-eyes approval') || msg.includes('x-approval-request-id'))
  );
}

export interface ApprovalHelperBundle {
  action_kind: string;
  target_id: string;
  canonical_json: string;
}

export function validateOptionalApprovalUuid(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  return APPROVAL_UUID_REGEX.test(trimmed)
    ? null
    : '4-Eyes approval request ID must be a valid UUID.';
}

export function canonicalizeJsonValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeJsonValue(item));
  }
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    const keys = Object.keys(value as Record<string, unknown>).sort();
    for (const k of keys) {
      const v = (value as Record<string, unknown>)[k];
      if (v !== undefined) {
        out[k] = canonicalizeJsonValue(v);
      }
    }
    return out;
  }
  return value;
}

export function canonicalJsonStringify(value: unknown): string {
  return JSON.stringify(canonicalizeJsonValue(value));
}

export function buildApprovalHelper(
  actionKind: string,
  targetId: string,
  payload: Record<string, unknown>,
): ApprovalHelperBundle {
  return {
    action_kind: actionKind,
    target_id: targetId,
    canonical_json: canonicalJsonStringify(payload),
  };
}

export async function computeCanonicalSha256Hex(value: unknown): Promise<string | null> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) return null;
  try {
    const bytes = new TextEncoder().encode(canonicalJsonStringify(value));
    const digest = await subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  } catch {
    return null;
  }
}

export const APPROVAL_STATUS = {
  PENDING: 'pending',
  APPROVED: 'approved',
  REJECTED: 'rejected',
  CONSUMED: 'consumed',
  EXPIRED: 'expired',
} as const;

export type ApprovalActionStatus =
  (typeof APPROVAL_STATUS)[keyof typeof APPROVAL_STATUS];

const APPROVAL_ACTION_LABELS: Record<string, string> = {
  'host.pty': 'Host PTY Session',
  'host.shell_approval': 'Approve Host Shell',
  'host.drain': 'Drain Node',
  'host.rotate_token': 'Rotate Host Token',
  'host.systemd_stop': 'Stop Systemd Service',
  'host.k8s_rescue': 'K8s Node Rescue',
  'host.file_mutate': 'Host File Mutation',
  'host.process_signal': 'Host Process Signal',
  'host.firewall_mutate': 'Host Firewall Rule Mutation',
  'host.packages_mutate': 'Host OS Packages Update',
  'host.cron_mutate': 'Host Managed Cron Mutation',
  'host.nginx_mutate': 'Host Nginx Vhost Mutation',
  'automation.script_run': 'Multi-Host Script Run',
  'backup.restore': 'Live Backup Restore',
  'backup.rollback': 'Backup Rollback',
  'backup_policy.delete': 'Delete Backup Policy',
  'member.promote_admin': 'Promote Admin',
  'member.invite_admin': 'Invite Admin',
  'member.add_admin': 'Add Admin',
  'member.bind_telegram': 'Bind Telegram 4-Eyes',
  'settings.security_downgrade': 'Security Policy Downgrade',
  'automation.playbook.trigger': 'Trigger Playbook',
  'k8s.kube_system.mutate': 'K8s Privileged Apply',
  'k8s.secret.mutate': 'Kubernetes Secret Mutation',
  'docker.stack.bind_mount': 'Stack Bind Mount',
  'docker.stack.remove_volumes': 'Remove Stack Volumes',
  'docker.volume.remove': 'Remove Volume',
  'docker.volume.prune': 'Prune Volumes',
  'docker.network.prune': 'Prune Networks',
  'docker.container.remove': 'Remove Container',
  'docker.image.remove': 'Remove Image',
  'docker.image.prune': 'Prune Images',
  'registry.mutate': 'Update Registry',
  'registry.delete': 'Delete Registry',
  'cluster.mutate': 'Mutate Cluster',
  'helm.repo.mutate': 'Update Helm Repository',
  'helm.repo.delete': 'Delete Helm Repository',
  'helm.install': 'Install Helm Release',
  'helm.upgrade': 'Upgrade Helm Release',
  'helm.rollback': 'Helm Rollback',
  'helm.uninstall': 'Helm Uninstall',
  'drift.accept_baseline': 'Accept Drift Baseline',
  'apikey.create': 'Create API Key',
  'apikey.rotate': 'Rotate API Key',
  'agent.token.issue': 'Issue Agent Token',
  'pg.promote': 'PG Standby Promote',
  'gitops.sync': 'GitOps Sync',
  'gitops.delete_webhook': 'Delete GitOps Webhook',
  'deploy.app.mutate': 'Mutate Deploy App',
  'deploy.app.delete': 'Delete Deploy App',
  'deploy.app.trigger': 'Trigger Deploy App',
  'deploy.app.rollback': 'Rollback Deploy App',
  'db_ops.conn.mutate': 'Mutate DB Connection',
  'db_ops.conn.delete': 'Delete DB Connection',
  'db_ops.conn.dump': 'Logical Database Dump',
  'db_ops.session.signal': 'Signal PostgreSQL Session',
  'iam.role.mutate': 'Mutate IAM Role',
  'iam.role.delete': 'Delete IAM Role',
  'iam.member_policy.update': 'Update Member IAM Policy',
  'git_provider.mutate': 'Mutate Git Provider / Webhook',
  'git_provider.delete': 'Delete Git Provider',
  'host.sysctl_mutate': 'Host Sysctl Mutation',
  'swarm.node.availability': 'Swarm Node Availability',
  'automation.script_schedule.mutate': 'Mutate Script Schedule',
  'backup_policy.etcd_mutate': 'Mutate Etcd Backup Policy',
  'host.capability_lease.grant': 'Grant Node Capability Lease',
  'host.k8s_rescue.etcd_recover': 'Recover Corrupt Etcd Data Dir',
  'host.security_hardening.apply': 'Apply Host Security Hardening',
  'host.secops.ip_banlist.mutate': 'Mutate Host IP Banlist',
  'vault.secret.rotate': 'Rotate Vault Secret',
};

export function formatApprovalActionLabel(actionKind: string | null | undefined): string {
  if (!actionKind) return 'Change Request';
  const clean = actionKind.trim().toLowerCase();
  if (APPROVAL_ACTION_LABELS[clean]) return APPROVAL_ACTION_LABELS[clean];
  return clean
    .split(/[._-]+/)
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(' ');
}

export interface ChangeRequestDto {
  id: string;
  workspace_id: string;
  action_kind: string;
  target_id: string;
  payload_sha256: string;
  requested_by: string;
  approved_by: string | null;
  status: ApprovalActionStatus;
  reason: string | null;
  created_at: string;
  decided_at: string | null;
  expires_at: string;
}

export interface ListApprovalsFilter {
  status?: ApprovalActionStatus;
  action_kind?: string;
  target_id?: string;
  limit?: number;
  cursor?: string;
}

export interface CreateApprovalRequest {
  action_kind: string;
  target_id: string;
  payload_sha256?: string;
  payload?: Record<string, unknown>;
  reason?: string;
  ttl_secs?: number;
}

export async function createApproval(
  payload: CreateApprovalRequest,
  signal?: AbortSignal,
): Promise<ApiEnvelope<ChangeRequestDto>> {
  return apiClient.request<ChangeRequestDto>('/api/v1/approvals', {
    method: 'POST',
    body: JSON.stringify(payload),
    signal,
  });
}

export async function listApprovals(
  filter: ListApprovalsFilter = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<ChangeRequestDto[]>> {
  const params = new URLSearchParams();
  if (filter.cursor) params.set('cursor', filter.cursor);
  params.set('limit', String(Math.min(100, Math.max(1, filter.limit ?? 50))));
  if (filter.status) params.set('status', filter.status);
  if (filter.action_kind?.trim()) params.set('action_kind', filter.action_kind.trim());
  if (filter.target_id?.trim()) params.set('target_id', filter.target_id.trim());
  return apiClient.request<ChangeRequestDto[]>(`/api/v1/approvals?${params.toString()}`, {
    method: 'GET',
    signal,
  });
}

export async function approveApproval(id: string): Promise<ApiEnvelope<ChangeRequestDto>> {
  return apiClient.request<ChangeRequestDto>(
    `/api/v1/approvals/${encodeURIComponent(id)}/approve`,
    { method: 'POST' },
  );
}

export async function rejectApproval(
  id: string,
  reason?: string,
): Promise<ApiEnvelope<ChangeRequestDto>> {
  const cleanReason = reason?.trim();
  return apiClient.request<ChangeRequestDto>(
    `/api/v1/approvals/${encodeURIComponent(id)}/reject`,
    {
      method: 'POST',
      body: cleanReason ? JSON.stringify({ reason: cleanReason }) : undefined,
    },
  );
}

// =============================================================================
// Stage 9 Canonical 4-Eyes Approval Payload Builders (v13..v17)
// Byte-for-byte parity with crates/control-plane/src/approvals/stage9_payloads.rs
// =============================================================================

export const ACTION_HOST_SYSCTL_WRITE = 'host.sysctl_mutate';
export const ACTION_SWARM_NODE_AVAILABILITY = 'swarm.node.availability';
export const ACTION_PLAYBOOK_TRIGGER = 'automation.playbook.trigger';
export const ACTION_SCRIPT_SCHEDULE_MUTATE = 'automation.script_schedule.mutate';
export const ACTION_BACKUP_ETCD_POLICY_MUTATE = 'backup_policy.etcd_mutate';

export const MAX_SYSCTL_MUTATION_ENTRIES = 32;
export const MAX_SCRIPT_SCHEDULE_TARGET_NODES = 200;
export const MAX_K8S_SECRET_CREATE_DATA_BYTES = 1024 * 1024;

export const SWARM_NODE_AVAILABILITY = {
  ACTIVE: 'active',
  PAUSE: 'pause',
  DRAIN: 'drain',
} as const;

export type SwarmNodeAvailability =
  (typeof SWARM_NODE_AVAILABILITY)[keyof typeof SWARM_NODE_AVAILABILITY];

export const K8S_SECRET_CREATE_ENCODING = {
  UTF8: 'utf8',
  BASE64: 'base64',
} as const;

export type K8sSecretCreateEncoding =
  (typeof K8S_SECRET_CREATE_ENCODING)[keyof typeof K8S_SECRET_CREATE_ENCODING];

export const K8S_SECRET_CREATE_MODE = 'create' as const;

export const STAGE9_BACKUP_DRIVER = {
  ETCD: 'etcd',
} as const;

export type Stage9BackupDriver =
  (typeof STAGE9_BACKUP_DRIVER)[keyof typeof STAGE9_BACKUP_DRIVER];

export const STAGE9_BACKUP_DEST_KIND = {
  S3_WORM: 's3_worm',
  S3_STANDARD: 's3_standard',
  LOCAL_NFS: 'local_nfs',
} as const;

export type Stage9BackupDestKind =
  (typeof STAGE9_BACKUP_DEST_KIND)[keyof typeof STAGE9_BACKUP_DEST_KIND];

export interface SysctlKeyValueInput {
  key: string;
  value: string;
}

export interface HostSysctlApplyApprovalInput {
  node_id: string;
  entries: readonly SysctlKeyValueInput[];
  persist: boolean;
}

export interface SwarmNodeAvailabilityApprovalInput {
  node_id: string;
  target_node: string;
  availability: SwarmNodeAvailability;
}

export interface ScriptScheduleMutateApprovalInput {
  template_id: string;
  cron_enabled: boolean;
  cron_expr?: string | null;
  target_node_ids: readonly string[];
  script_sha256: string;
}

export interface K8sSecretCreateEntryInput {
  key: string;
  encoding: K8sSecretCreateEncoding;
  value: string;
}

export interface K8sSecretCreateApprovalInput {
  clusterId: string;
  namespace: string;
  name: string;
  secretType: string;
  entries: readonly K8sSecretCreateEntryInput[];
}

export interface BackupPolicyEtcdUpsertApprovalInput {
  node_id: string;
  policy_id?: string | null;
  name: string;
  driver?: Stage9BackupDriver;
  target_path_or_db: string;
  secret_ref: string;
  x25519_public_key: string;
  dest_kind: Stage9BackupDestKind;
  dest_uri: string;
  cron_expr: string;
}

const HEX_64_LOWER_REGEX = /^[0-9a-f]{64}$/;
const DOCKER_IDENT_REGEX = /^[A-Za-z0-9_.:-]{1,128}$/;
const K8S_SECRET_KEY_REGEX = /^[A-Za-z0-9._-]{1,253}$/;
const STRICT_STD_BASE64_REGEX =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const SECRET_REF_ENV_REGEX = /^env:[A-Z0-9_]{1,128}$/;
const SECRET_REF_VAULT_PREFIX = 'vault:';
const NIL_UUID_REGEX = /^0{8}-0{4}-0{4}-0{4}-0{12}$/;

function normalizeRequiredSecretRef(raw: string): string {
  const trimmed = normalizeRequiredText(raw, 'secret_ref');
  if (SECRET_REF_ENV_REGEX.test(trimmed)) {
    return trimmed;
  }
  if (trimmed.slice(0, SECRET_REF_VAULT_PREFIX.length).toLowerCase() === SECRET_REF_VAULT_PREFIX) {
    const uuidPart = trimmed.slice(SECRET_REF_VAULT_PREFIX.length).toLowerCase();
    if (!APPROVAL_UUID_REGEX.test(uuidPart)) {
      throw new Error('vault secret_ref must carry a canonical lowercase UUID');
    }
    if (NIL_UUID_REGEX.test(uuidPart)) {
      throw new Error('vault secret_ref UUID must not be nil');
    }
    return `${SECRET_REF_VAULT_PREFIX}${uuidPart}`;
  }
  throw new Error(
    'secret_ref must match ^env:[A-Z0-9_]{1,128}$ or ^vault:<canonical-lowercase-uuid>$',
  );
}
const SWARM_AVAILABILITY_SET: ReadonlySet<string> = new Set(
  Object.values(SWARM_NODE_AVAILABILITY),
);
const STAGE9_DEST_KIND_SET: ReadonlySet<string> = new Set(
  Object.values(STAGE9_BACKUP_DEST_KIND),
);
const K8S_SECRET_CREATE_ENCODING_SET: ReadonlySet<string> = new Set(
  Object.values(K8S_SECRET_CREATE_ENCODING),
);

const stage9Utf8Encoder = new TextEncoder();

function compareUtf8Lex(a: string, b: string): number {
  if (a === b) return 0;
  const ba = stage9Utf8Encoder.encode(a);
  const bb = stage9Utf8Encoder.encode(b);
  const len = Math.min(ba.length, bb.length);
  for (let i = 0; i < len; i += 1) {
    if (ba[i] !== bb[i]) return ba[i] - bb[i];
  }
  return ba.length - bb.length;
}

function normalizeRequiredUuid(raw: string, fieldName: string): string {
  const clean = raw.trim().toLowerCase();
  if (!APPROVAL_UUID_REGEX.test(clean)) {
    throw new Error(`${fieldName} must be a valid canonical UUID`);
  }
  return clean;
}

function normalizeRequiredText(raw: string, fieldName: string): string {
  const clean = raw.trim();
  if (!clean) {
    throw new Error(`${fieldName} must not be empty`);
  }
  return clean;
}

function normalizeRequiredHex64(raw: string, fieldName: string): string {
  const clean = raw.trim().toLowerCase();
  if (!HEX_64_LOWER_REGEX.test(clean)) {
    throw new Error(`${fieldName} must be a 64-character hexadecimal string`);
  }
  return clean;
}

function encodeU64Be(len: number): Uint8Array {
  const buf = new Uint8Array(8);
  const view = new DataView(buf.buffer);
  view.setUint32(0, Math.floor(len / 0x1_0000_0000), false);
  view.setUint32(4, len >>> 0, false);
  return buf;
}

function decodeStrictBase64Bytes(raw: string, keyName: string): Uint8Array {
  const clean = raw.trim();
  if (!STRICT_STD_BASE64_REGEX.test(clean)) {
    throw new Error(`Invalid base64 value for Kubernetes Secret key '${keyName}'`);
  }
  const binary = globalThis.atob(clean);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function decodeAndSortK8sSecretCreateEntries(
  entries: readonly K8sSecretCreateEntryInput[],
): { key: string; keyBytes: Uint8Array; valueBytes: Uint8Array }[] {
  const seen = new Set<string>();
  const decoded: { key: string; keyBytes: Uint8Array; valueBytes: Uint8Array }[] = [];
  let totalDecodedBytes = 0;

  for (const entry of entries) {
    const key = entry.key.trim();
    if (!K8S_SECRET_KEY_REGEX.test(key)) {
      throw new Error(
        `Invalid Kubernetes Secret key '${key}'; must match [A-Za-z0-9._-]{1,253}`,
      );
    }
    if (seen.has(key)) {
      throw new Error(`Duplicate Kubernetes Secret key '${key}' in create payload`);
    }
    if (!K8S_SECRET_CREATE_ENCODING_SET.has(entry.encoding)) {
      throw new Error(`Unsupported Kubernetes Secret entry encoding '${String(entry.encoding)}'`);
    }
    seen.add(key);

    const keyBytes = stage9Utf8Encoder.encode(key);
    const valueBytes =
      entry.encoding === K8S_SECRET_CREATE_ENCODING.BASE64
        ? decodeStrictBase64Bytes(entry.value, key)
        : stage9Utf8Encoder.encode(entry.value);

    totalDecodedBytes += valueBytes.byteLength;
    if (totalDecodedBytes > MAX_K8S_SECRET_CREATE_DATA_BYTES) {
      throw new Error(
        `Kubernetes Secret decoded data exceeds maximum ${MAX_K8S_SECRET_CREATE_DATA_BYTES} bytes`,
      );
    }
    decoded.push({ key, keyBytes, valueBytes });
  }

  decoded.sort((a, b) => compareUtf8Lex(a.key, b.key));
  return decoded;
}

/**
 * Canonical `host.sysctl_mutate` 4-Eyes payload (`v13_host_sysctl_apply`).
 * Trims keys/values, rejects duplicates/empty items, and sorts lexicographically by UTF-8 `key`.
 */
export function buildHostSysctlApplyApprovalPayload(
  input: HostSysctlApplyApprovalInput,
): Record<string, unknown> {
  const nodeId = normalizeRequiredUuid(input.node_id, 'node_id');
  if (
    !Array.isArray(input.entries) ||
    input.entries.length === 0 ||
    input.entries.length > MAX_SYSCTL_MUTATION_ENTRIES
  ) {
    throw new Error(
      `entries must contain 1..=${MAX_SYSCTL_MUTATION_ENTRIES} sysctl key/value items`,
    );
  }

  const seenKeys = new Set<string>();
  const normalized: { key: string; value: string }[] = [];
  for (const entry of input.entries) {
    const key = normalizeRequiredText(entry.key, 'sysctl entry key');
    const value = normalizeRequiredText(entry.value, 'sysctl entry value');
    if (seenKeys.has(key)) {
      throw new Error(`Duplicate sysctl key '${key}' in approval payload`);
    }
    seenKeys.add(key);
    normalized.push({ key, value });
  }

  normalized.sort((a, b) => compareUtf8Lex(a.key, b.key) || compareUtf8Lex(a.value, b.value));

  return {
    node_id: nodeId,
    entries: normalized,
    persist: Boolean(input.persist),
  };
}

/**
 * Canonical `swarm.node.availability` 4-Eyes payload (`v14_swarm_node_availability_drain`).
 */
export function buildSwarmNodeAvailabilityApprovalPayload(
  input: SwarmNodeAvailabilityApprovalInput,
): Record<string, unknown> {
  const nodeId = normalizeRequiredUuid(input.node_id, 'node_id');
  const targetNode = input.target_node.trim();
  if (
    !DOCKER_IDENT_REGEX.test(targetNode) ||
    targetNode === '.' ||
    targetNode.startsWith('-') ||
    targetNode.includes('..')
  ) {
    throw new Error(`Invalid Swarm target_node identifier '${targetNode}'`);
  }
  if (!SWARM_AVAILABILITY_SET.has(input.availability)) {
    throw new Error(`Invalid Swarm node availability '${String(input.availability)}'`);
  }

  return {
    node_id: nodeId,
    target_node: targetNode,
    availability: input.availability,
  };
}

/**
 * Canonical `automation.script_schedule.mutate` 4-Eyes payload (`v15_script_schedule_enable`).
 * Deduplicates and sorts `target_node_ids` ascending by canonical lowercase UUID string.
 */
export function buildScriptScheduleMutateApprovalPayload(
  input: ScriptScheduleMutateApprovalInput,
): Record<string, unknown> {
  const templateId = normalizeRequiredUuid(input.template_id, 'template_id');
  if (
    !Array.isArray(input.target_node_ids) ||
    input.target_node_ids.length > MAX_SCRIPT_SCHEDULE_TARGET_NODES
  ) {
    throw new Error(
      `target_node_ids must be an array of at most ${MAX_SCRIPT_SCHEDULE_TARGET_NODES} node UUIDs`,
    );
  }

  const dedupedNodes = new Set<string>();
  for (const rawNodeId of input.target_node_ids) {
    dedupedNodes.add(normalizeRequiredUuid(rawNodeId, 'target_node_ids[]'));
  }
  const sortedNodeIds = Array.from(dedupedNodes).sort(compareUtf8Lex);
  const cronExpr =
    input.cron_expr === null || input.cron_expr === undefined ? null : input.cron_expr.trim();
  const scriptSha256 = normalizeRequiredHex64(input.script_sha256, 'script_sha256');

  return {
    template_id: templateId,
    cron_enabled: Boolean(input.cron_enabled),
    cron_expr: cronExpr,
    target_node_ids: sortedNodeIds,
    script_sha256: scriptSha256,
  };
}

async function hashSortedK8sSecretCreateEntries(
  sorted: readonly { key: string; keyBytes: Uint8Array; valueBytes: Uint8Array }[],
): Promise<string> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('WebCrypto SHA-256 unavailable while hashing Kubernetes Secret entries');
  }
  const chunks: Uint8Array[] = [
    stage9Utf8Encoder.encode('k8sagents-k8s-secret-mutate-v1:'),
    stage9Utf8Encoder.encode('create\0'),
  ];
  for (const item of sorted) {
    chunks.push(
      encodeU64Be(item.keyBytes.byteLength),
      item.keyBytes,
      encodeU64Be(item.valueBytes.byteLength),
      item.valueBytes,
    );
  }
  chunks.push(stage9Utf8Encoder.encode(':remove:'));

  const totalLen = chunks.reduce((acc, c) => acc + c.byteLength, 0);
  const merged = new Uint8Array(totalLen);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }

  const digest = await subtle.digest('SHA-256', merged.buffer);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Byte-for-byte parity with `stage9_payloads::compute_k8s_secret_create_entries_sha256`
 * (`u64-BE` length-prefixed framing with `create\0` mode and `:remove:` trailer).
 */
export async function computeK8sSecretCreateEntriesSha256(
  entries: readonly K8sSecretCreateEntryInput[],
): Promise<string> {
  return hashSortedK8sSecretCreateEntries(decodeAndSortK8sSecretCreateEntries(entries));
}

/**
 * Canonical `k8s.secret.mutate` (`mode: "create"`) 4-Eyes payload (`v16_k8s_secret_create_tls`).
 * Never includes plaintext Secret values in the returned approval JSON.
 */
export async function buildK8sSecretCreateApprovalPayload(
  input: K8sSecretCreateApprovalInput,
): Promise<Record<string, unknown>> {
  const clusterId = normalizeRequiredUuid(input.clusterId, 'clusterId');
  const namespace = normalizeRequiredText(input.namespace, 'namespace');
  const name = normalizeRequiredText(input.name, 'name');
  const secretType = normalizeRequiredText(input.secretType, 'secretType');
  if (!Array.isArray(input.entries)) {
    throw new Error('entries must be an array');
  }

  const sorted = decodeAndSortK8sSecretCreateEntries(input.entries);
  const entriesSha256 = await hashSortedK8sSecretCreateEntries(sorted);

  return {
    cluster_id: clusterId,
    namespace,
    name,
    secret_type: secretType,
    mode: K8S_SECRET_CREATE_MODE,
    entries_sha256: entriesSha256,
    key_names: sorted.map((item) => item.key),
  };
}

/**
 * Canonical `backup_policy.etcd_mutate` 4-Eyes payload (`v17_backup_policy_etcd_upsert`).
 * Binds canonical trimmed lowercase 64-hex `x25519_public_key` and preserves explicit `null` `policy_id`.
 */
export function buildBackupPolicyEtcdUpsertApprovalPayload(
  input: BackupPolicyEtcdUpsertApprovalInput,
): Record<string, unknown> {
  const nodeId = normalizeRequiredUuid(input.node_id, 'node_id');
  const policyId =
    input.policy_id === null || input.policy_id === undefined
      ? null
      : normalizeRequiredUuid(input.policy_id, 'policy_id');
  if (input.driver !== undefined && input.driver !== STAGE9_BACKUP_DRIVER.ETCD) {
    throw new Error(`Invalid etcd backup policy driver '${String(input.driver)}'`);
  }
  const name = normalizeRequiredText(input.name, 'name');
  const targetPathOrDb = normalizeRequiredText(input.target_path_or_db, 'target_path_or_db');
  const secretRef = normalizeRequiredSecretRef(input.secret_ref);
  const x25519PublicKey = normalizeRequiredHex64(input.x25519_public_key, 'x25519_public_key');
  if (!STAGE9_DEST_KIND_SET.has(input.dest_kind)) {
    throw new Error(`Invalid backup dest_kind '${String(input.dest_kind)}'`);
  }
  const destUri = normalizeRequiredText(input.dest_uri, 'dest_uri');
  const cronExpr = normalizeRequiredText(input.cron_expr, 'cron_expr');

  return {
    node_id: nodeId,
    policy_id: policyId,
    name,
    driver: STAGE9_BACKUP_DRIVER.ETCD,
    target_path_or_db: targetPathOrDb,
    secret_ref: secretRef,
    x25519_public_key: x25519PublicKey,
    dest_kind: input.dest_kind,
    dest_uri: destUri,
    cron_expr: cronExpr,
  };
}

// =============================================================================
// Stage 10 Canonical 4-Eyes Approval Payload Builders (v18..v20)
// Byte-for-byte parity with crates/control-plane/src/approvals/stage10_payloads.rs
// =============================================================================

export const ACTION_HOST_CAPABILITY_LEASE_GRANT = 'host.capability_lease.grant';
export const ACTION_HOST_K8S_ETCD_RECOVER = 'host.k8s_rescue.etcd_recover';
export const ACTION_HOST_SECURITY_HARDENING = 'host.security_hardening.apply';

export const MAX_NODE_LEASE_CAPABILITIES = 16;
export const MAX_NODE_LEASE_REASON_LEN = 512;

export const NODE_LEASE_CAPABILITY = {
  K8S_CONTROL_PLANE_RESCUE: 'k8s_control_plane_rescue',
  K8S_LOCAL_RELAY: 'k8s_local_relay',
  SYSCTL_WRITE: 'sysctl_write',
  ETCD_SNAPSHOT: 'etcd_snapshot',
  SYSTEMD_MUTATE: 'systemd_mutate',
  CERTBOT_ISSUE: 'certbot_issue',
  DB_MUTATIONS: 'db_mutations',
  HOST_PTY: 'host_pty',
  SCRIPT_RUNNER: 'script_runner',
  HOST_FILES_MUTATE: 'host_files_mutate',
  FIREWALL_AND_HARDENING: 'firewall_and_hardening',
  ROOT_CONTAINER_EXEC: 'root_container_exec',
} as const;

export type NodeLeaseCapability =
  (typeof NODE_LEASE_CAPABILITY)[keyof typeof NODE_LEASE_CAPABILITY];

export const NODE_LEASE_MODE = {
  JIT: 'jit',
  WORKSPACE_MANAGED: 'workspace_managed',
} as const;

export type NodeLeaseMode = (typeof NODE_LEASE_MODE)[keyof typeof NODE_LEASE_MODE];

export const K8S_ETCD_REPAIR_ACTION_KIND = 'repair_etcd_data_dir' as const;

const NODE_LEASE_CAPABILITY_SET: ReadonlySet<string> = new Set(
  Object.values(NODE_LEASE_CAPABILITY),
);
const NODE_LEASE_MODE_SET: ReadonlySet<string> = new Set(Object.values(NODE_LEASE_MODE));

export interface NodeCapabilityLeaseGrantApprovalInput {
  node_id: string;
  capabilities: readonly NodeLeaseCapability[];
  lease_mode: NodeLeaseMode;
  ttl_secs: number;
  reason?: string | null;
}

export interface K8sEtcdRecoverApprovalInput {
  node_id: string;
  allow_clean_rebootstrap_on_unrecoverable: boolean;
}

export interface HostSecurityHardeningApprovalInput {
  node_id: string;
  dry_run: boolean;
  close_docker_tcp_2375: boolean;
  restrict_redis_6379_to_local_and_lan: boolean;
  ensure_lan_safe_host_firewall: boolean;
  lock_down_exposed_internal_services?: boolean;
  restrict_k8s_control_ports_to_lan?: boolean;
  throttle_ssh_port_22_bruteforce?: boolean;
}

/**
 * Canonical `host.capability_lease.grant` 4-Eyes payload (`v18_node_capability_lease_grant`).
 * Deduplicates and sorts `capabilities` ascending by UTF-8 `snake_case` identifier without mutating caller input.
 */
export function buildNodeCapabilityLeaseGrantApprovalPayload(
  input: NodeCapabilityLeaseGrantApprovalInput,
): Record<string, unknown> {
  const nodeId = normalizeRequiredUuid(input.node_id, 'node_id');
  if (!Array.isArray(input.capabilities) || input.capabilities.length === 0) {
    throw new Error(`capabilities must contain 1..=${MAX_NODE_LEASE_CAPABILITIES} items`);
  }
  const deduped = new Set<string>();
  for (const cap of input.capabilities) {
    if (!NODE_LEASE_CAPABILITY_SET.has(cap)) {
      throw new Error(`Invalid node lease capability '${String(cap)}'`);
    }
    deduped.add(cap);
  }
  if (deduped.size === 0 || deduped.size > MAX_NODE_LEASE_CAPABILITIES) {
    throw new Error(`capabilities must contain 1..=${MAX_NODE_LEASE_CAPABILITIES} unique items`);
  }
  if (!NODE_LEASE_MODE_SET.has(input.lease_mode)) {
    throw new Error(`Invalid node lease mode '${String(input.lease_mode)}'`);
  }
  if (!Number.isInteger(input.ttl_secs) || input.ttl_secs < 1) {
    throw new Error('ttl_secs must be a positive integer');
  }
  const reason = (input.reason ?? '').trim();
  if (reason.length > MAX_NODE_LEASE_REASON_LEN) {
    throw new Error(`reason must be <= ${MAX_NODE_LEASE_REASON_LEN} characters`);
  }

  return {
    node_id: nodeId,
    capabilities: Array.from(deduped).sort(compareUtf8Lex),
    lease_mode: input.lease_mode,
    ttl_secs: input.ttl_secs,
    reason,
  };
}

/**
 * Canonical `host.k8s_rescue.etcd_recover` 4-Eyes payload (`v19_k8s_etcd_corrupt_recovery`).
 */
export function buildK8sEtcdRecoverApprovalPayload(
  input: K8sEtcdRecoverApprovalInput,
): Record<string, unknown> {
  const nodeId = normalizeRequiredUuid(input.node_id, 'node_id');
  return {
    node_id: nodeId,
    action: {
      kind: K8S_ETCD_REPAIR_ACTION_KIND,
      allow_clean_rebootstrap_on_unrecoverable: Boolean(
        input.allow_clean_rebootstrap_on_unrecoverable,
      ),
    },
  };
}

/**
 * Canonical `host.security_hardening.apply` 4-Eyes payload (`v20_host_security_hardening_apply`
 * and Stage 11 `v21_host_security_hardening_v2_apply`).
 * Inserts Stage 11 keys strictly when truthy so `v20` canonical JSON & SHA-256 remain byte-identical.
 */
export function buildHostSecurityHardeningApprovalPayload(
  input: HostSecurityHardeningApprovalInput,
): Record<string, unknown> {
  const nodeId = normalizeRequiredUuid(input.node_id, 'node_id');
  const closeDocker = Boolean(input.close_docker_tcp_2375);
  const restrictRedis = Boolean(input.restrict_redis_6379_to_local_and_lan);
  const ensureFirewall = Boolean(input.ensure_lan_safe_host_firewall);
  const lockInternal = Boolean(input.lock_down_exposed_internal_services);
  const restrictK8s = Boolean(input.restrict_k8s_control_ports_to_lan);
  const throttleSsh = Boolean(input.throttle_ssh_port_22_bruteforce);
  if (
    !closeDocker &&
    !restrictRedis &&
    !ensureFirewall &&
    !lockInternal &&
    !restrictK8s &&
    !throttleSsh
  ) {
    throw new Error('At least one host security hardening action must be enabled');
  }
  const payload: Record<string, unknown> = {
    node_id: nodeId,
    dry_run: Boolean(input.dry_run),
    close_docker_tcp_2375: closeDocker,
    restrict_redis_6379_to_local_and_lan: restrictRedis,
    ensure_lan_safe_host_firewall: ensureFirewall,
  };
  if (lockInternal) payload.lock_down_exposed_internal_services = true;
  if (restrictK8s) payload.restrict_k8s_control_ports_to_lan = true;
  if (throttleSsh) payload.throttle_ssh_port_22_bruteforce = true;
  return payload;
}

// =============================================================================
// Stage 12 Re-Exports (`v22_host_secops_ip_banlist_mutate`)
// =============================================================================

export {
  ACTION_HOST_IP_BANLIST_MUTATE,
  buildHostIpBanlistApprovalPayload,
  type HostIpBanlistApprovalInput,
} from '@/api/secops';
