import { ACTION_BACKUP_ETCD_POLICY_MUTATE } from '@/api/approvals';
import { apiClient, type ApiEnvelope } from '@/api/client';
import { isVaultSecretRef } from '@/api/vault';

export const SECRET_REF_REGEX = /^env:[A-Z0-9_]+$/;
export const BACKUP_UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export const DOCKER_VOLUME_NAME_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/;
export const DEFAULT_ETCD_ENDPOINT_HINT = 'https://127.0.0.1:2379'; // hardcode-allow: default local loopback etcd endpoint hint

export const MIN_BACKUP_TIMEOUT_SECS = 60;
export const MAX_BACKUP_TIMEOUT_SECS = 14_400;
export const DEFAULT_BACKUP_TIMEOUT_SECS = 1_800;
export const MIN_BACKUP_BWLIMIT_KBPS = 256;
export const MAX_BACKUP_BWLIMIT_KBPS = 10_485_760;
export const MAX_GFS_RETENTION_COUNT = 3_650;
export const MAX_REPLICA_LAG_SECS = 86_400;
export const MAX_MIN_FREE_BYTES = 1_125_899_906_842_624;

export const BACKUP_DRIVER = {
  POSTGRES: 'postgres',
  VOLUME_DIR: 'volume_dir',
  MYSQL: 'mysql',
  MONGODB: 'mongodb',
  VALKEY: 'valkey',
  ETCD: 'etcd',
} as const;
export type BackupDriver = (typeof BACKUP_DRIVER)[keyof typeof BACKUP_DRIVER];

export const BACKUP_DEST_KIND = {
  S3_WORM: 's3_worm',
  S3_STANDARD: 's3_standard',
  LOCAL_NFS: 'local_nfs',
} as const;
export type BackupDestKind = (typeof BACKUP_DEST_KIND)[keyof typeof BACKUP_DEST_KIND];

export type BackupTriggerKind = 'cron' | 'manual' | 'verify' | 'restore' | 'pre_restore';
export type BackupRunStatus = 'queued' | 'running' | 'succeeded' | 'failed' | 'archived';
export type BackupJobPhase =
  | 'queued'
  | 'preflight'
  | 'dumping'
  | 'encrypting'
  | 'uploading'
  | 'verifying'
  | 'restoring'
  | 'swapping'
  | 'rolled_back'
  | 'completed'
  | 'failed';

export interface BackupDriverOptions {
  prefer_replica?: boolean;
  max_replica_lag_secs?: number | null;
  mongo_oplog?: boolean;
  mysql_gtid_purged_off?: boolean;
  strip_definer?: boolean;
  create_pre_restore_snapshot?: boolean | null;
  docker_volume_name?: string | null;
}

export interface BackupPolicyCallOptions {
  stepUpToken?: string;
  approvalRequestId?: string;
  signal?: AbortSignal;
}

export interface RetentionPolicySpec {
  daily?: number | null;
  weekly?: number | null;
  monthly?: number | null;
  min_free_bytes?: number | null;
}

export interface BackupPolicyDto {
  id: string;
  workspace_id: string;
  node_id: string;
  name: string;
  driver: BackupDriver;
  target_path_or_db: string;
  secret_ref: string;
  x25519_public_key: string;
  dest_kind: BackupDestKind;
  dest_uri: string;
  cron_expr: string;
  retention_count: number;
  enabled: boolean;
  next_run_at: string;
  locked_until: string | null;
  timeout_secs: number;
  bwlimit_kbps: number | null;
  auto_verify: boolean;
  retention_policy: RetentionPolicySpec;
  driver_options: BackupDriverOptions;
  docker_volume_name?: string | null;
  created_at: string;
}

export interface CreateBackupPolicyRequest {
  node_id: string;
  name: string;
  driver: BackupDriver;
  target_path_or_db?: string;
  docker_volume_name?: string | null;
  secret_ref: string;
  x25519_public_key: string;
  dest_kind: BackupDestKind;
  dest_uri: string;
  cron_expr: string;
  retention_count?: number;
  enabled?: boolean;
  timeout_secs?: number;
  bwlimit_kbps?: number | null;
  auto_verify?: boolean;
  retention_policy?: RetentionPolicySpec;
  driver_options?: BackupDriverOptions;
}

export interface UpdateBackupPolicyRequest {
  node_id?: string;
  name?: string;
  driver?: BackupDriver;
  target_path_or_db?: string;
  docker_volume_name?: string | null;
  secret_ref?: string;
  x25519_public_key?: string;
  dest_kind?: BackupDestKind;
  dest_uri?: string;
  cron_expr?: string;
  retention_count?: number;
  enabled?: boolean;
  timeout_secs?: number;
  bwlimit_kbps?: number | null;
  auto_verify?: boolean;
  retention_policy?: RetentionPolicySpec;
  driver_options?: BackupDriverOptions;
}

export interface BackupRunDto {
  id: string;
  workspace_id: string;
  policy_id: string;
  node_id: string;
  trigger_kind: BackupTriggerKind;
  status: BackupRunStatus;
  phase: BackupJobPhase;
  progress_bytes: number;
  throughput_bps: number | null;
  artifact_uri: string | null;
  sha256_manifest: string | null;
  bytes_uncompressed: number | null;
  bytes_compressed: number | null;
  error_message: string | null;
  started_at: string;
  finished_at: string | null;
  verified_at: string | null;
  source_run_id: string | null;
  pre_restore_run_id: string | null;
  run_metadata: Record<string, unknown>;
}

export interface VerifyRunResponse {
  verified: boolean;
  run: BackupRunDto;
  object_lock_mode: string | null;
  object_lock_retain_until: string | null;
}

export interface RestoreSubmission {
  dry_run: boolean;
  secret_ref?: string;
  x25519_private_key: string;
  target_node_id?: string;
  target_path_or_db_override?: string;
  create_pre_restore_snapshot?: boolean;
}

export interface RollbackSubmission {
  secret_ref?: string;
  x25519_private_key: string;
}

export interface RestoreRunResponse {
  run: BackupRunDto;
  dry_run: boolean;
  message: string | null;
  detail: Record<string, unknown> | null;
}

export interface DestStorageSummaryDto {
  dest_kind: BackupDestKind;
  bytes_compressed: number;
  total_snapshots: number;
  verified_count: number;
  failed_24h: number;
  last_verified_at: string | null;
}

export interface BackupStorageSummaryDto {
  destinations: DestStorageSummaryDto[];
  total_bytes_compressed: number;
  total_snapshots: number;
  verified_count: number;
  failed_24h: number;
  last_verified_at: string | null;
}

export interface ListBackupPoliciesFilter {
  cursor?: string;
  limit?: number;
  node_id?: string;
  enabled?: boolean;
}

export interface ListBackupRunsFilter {
  cursor?: string;
  limit?: number;
  policy_id?: string;
  node_id?: string;
  status?: BackupRunStatus;
  trigger_kind?: BackupTriggerKind;
}

const SHELL_META_REGEX = /[;&|$`<>(){}*?'"]/;
// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_REGEX = /[\x00-\x1f\x7f]/;
const FORBIDDEN_TOP_DIRS = new Set([
  'etc',
  'usr',
  'bin',
  'sbin',
  'boot',
  'root',
  'proc',
  'sys',
  'dev',
  'lib',
  'lib64',
  'run',
  'windows',
]);

function isValidHostAbsPath(path: string): boolean {
  return path.startsWith('/') || /^[A-Za-z]:[/\\]/.test(path);
}

function isForbiddenSystemDir(raw: string): boolean {
  const trimmed = raw.trim();
  const withoutDrive = /^[A-Za-z]:/.test(trimmed) ? trimmed.slice(2) : trimmed;
  const segs = withoutDrive
    .split(/[/\\]/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0 && s !== '.');
  if (segs.length === 0) return true;
  const first = segs[0].toLowerCase();
  if (FORBIDDEN_TOP_DIRS.has(first)) return true;
  return first === 'var' && segs.length > 1 && segs[1].toLowerCase() === 'run';
}

function validateContainerName(container: string): string | null {
  if (
    !container ||
    container.length > 128 ||
    container.startsWith('-') ||
    container.startsWith('.') ||
    container.includes('..') ||
    !/^[A-Za-z0-9_.-]+$/.test(container)
  ) {
    return 'Docker container name must be 1–128 valid identifier characters.';
  }
  return null;
}

function validateSystemdUnit(unit: string): string | null {
  if (
    !unit ||
    unit.length > 128 ||
    unit.startsWith('-') ||
    unit.startsWith('.') ||
    unit.includes('..') ||
    !/^[A-Za-z0-9_.@-]+$/.test(unit)
  ) {
    return 'Systemd unit name must be 1–128 valid unit characters.';
  }
  return null;
}

function validateDbIdentifier(db: string): string | null {
  if (
    !db ||
    db.length > 256 ||
    db.startsWith('-') ||
    db.includes('://') ||
    db.includes('..') ||
    !/^[A-Za-z0-9_.-]+$/.test(db)
  ) {
    return 'Database target must be a valid database name or docker:<container>/<db> (pass DSN via env:VAR_NAME).';
  }
  return null;
}

export function driverSupportsReplica(driver: BackupDriver): boolean {
  return (
    driver === BACKUP_DRIVER.POSTGRES ||
    driver === BACKUP_DRIVER.MYSQL ||
    driver === BACKUP_DRIVER.MONGODB
  );
}

export function formatBackupDriverLabel(driver: BackupDriver | string): string {
  switch (driver) {
    case BACKUP_DRIVER.POSTGRES:
      return 'PostgreSQL';
    case BACKUP_DRIVER.MYSQL:
      return 'MySQL / MariaDB';
    case BACKUP_DRIVER.MONGODB:
      return 'MongoDB';
    case BACKUP_DRIVER.VALKEY:
      return 'Valkey / Redis';
    case BACKUP_DRIVER.VOLUME_DIR:
      return 'Volume Directory';
    case BACKUP_DRIVER.ETCD:
      return 'etcd (Kubernetes)';
    default:
      return driver;
  }
}

export function formatBackupDestLabel(dest: BackupDestKind | string): string {
  switch (dest) {
    case BACKUP_DEST_KIND.S3_WORM:
      return 'S3 WORM';
    case BACKUP_DEST_KIND.S3_STANDARD:
      return 'S3 Standard';
    case BACKUP_DEST_KIND.LOCAL_NFS:
      return 'Local NFS';
    default:
      return dest;
  }
}

export function isWormDowngrade(
  existingDest: BackupDestKind | null | undefined,
  nextDest: BackupDestKind,
): boolean {
  return existingDest === BACKUP_DEST_KIND.S3_WORM && nextDest !== BACKUP_DEST_KIND.S3_WORM;
}

export function validateDockerVolumeName(raw: string | null | undefined): string | null {
  const trimmed = (raw ?? '').trim();
  if (!trimmed) return null;
  if (trimmed.includes('..') || !DOCKER_VOLUME_NAME_REGEX.test(trimmed)) {
    return 'Docker volume name must match ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$ without "..".';
  }
  return null;
}

function isEtcdAllowedPrivateHost(hostRaw: string): boolean {
  const host = hostRaw.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (host === 'localhost' || host === '::1') return true;
  const ipv4Parts = host.split('.');
  if (ipv4Parts.length !== 4 || ipv4Parts.some((p) => !/^\d{1,3}$/.test(p))) {
    return false;
  }
  const octets = ipv4Parts.map((p) => Number(p));
  if (octets.some((o) => o < 0 || o > 255)) return false;
  const [a, b] = octets;
  if (a === 127) return true;
  if (a === 10) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  return a === 192 && b === 168;
}

export function validateTargetPathOrDb(
  driver: BackupDriver,
  raw: string,
  dockerVolumeName?: string | null,
): string | null {
  const trimmed = raw.trim();
  if (driver === BACKUP_DRIVER.VOLUME_DIR && !trimmed && (dockerVolumeName ?? '').trim()) {
    return validateDockerVolumeName(dockerVolumeName);
  }
  if (!trimmed || trimmed.length > 512 || CONTROL_CHAR_REGEX.test(trimmed) || SHELL_META_REGEX.test(trimmed)) {
    return 'Target must be 1–512 characters without control characters or shell metacharacters.';
  }
  if (driver === BACKUP_DRIVER.ETCD) {
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      return 'etcd endpoint must be a valid https:// URL (e.g. https://127.0.0.1:2379).';
    }
    if (parsed.protocol !== 'https:') {
      return 'etcd endpoint must use https:// (mTLS required).';
    }
    if (parsed.username || parsed.password || parsed.search || parsed.hash) {
      return 'etcd endpoint must not contain credentials, query strings, or fragments.';
    }
    if (!isEtcdAllowedPrivateHost(parsed.hostname)) {
      return 'etcd endpoint host must be localhost, loopback, or RFC1918 private IPv4.';
    }
    return null;
  }
  if (
    driver === BACKUP_DRIVER.POSTGRES ||
    driver === BACKUP_DRIVER.MYSQL ||
    driver === BACKUP_DRIVER.MONGODB
  ) {
    if (trimmed.startsWith('docker:')) {
      const rest = trimmed.slice('docker:'.length);
      const slashIdx = rest.indexOf('/');
      if (slashIdx < 0) {
        return 'Docker target must use format docker:<container>/<database>.';
      }
      const containerErr = validateContainerName(rest.slice(0, slashIdx));
      if (containerErr) return containerErr;
      return validateDbIdentifier(rest.slice(slashIdx + 1));
    }
    return validateDbIdentifier(trimmed);
  }
  if (driver === BACKUP_DRIVER.VOLUME_DIR) {
    if (trimmed.startsWith('docker:') || trimmed.includes('://')) {
      return 'Volume directory target must be an absolute host directory path.';
    }
    if (!isValidHostAbsPath(trimmed)) {
      return 'Volume directory target must be an absolute directory path.';
    }
    if (trimmed.split(/[/\\]/).some((seg) => seg === '..')) {
      return 'Volume directory target must not contain ".." path traversal.';
    }
    if (isForbiddenSystemDir(trimmed)) {
      return 'Volume directory target must not reference protected system directories.';
    }
    return null;
  }
  // valkey
  if (trimmed.includes('://') || /\s/.test(trimmed) || trimmed.split(/[/\\]/).some((seg) => seg === '..')) {
    return 'Valkey target must not contain URLs, whitespace, or ".." traversal.';
  }
  if (trimmed.startsWith('docker:')) {
    const rest = trimmed.slice('docker:'.length);
    const colonIdx = rest.indexOf(':');
    if (colonIdx < 0) {
      return 'Valkey Docker target must use format docker:<container>:</abs/dump.rdb>.';
    }
    const containerErr = validateContainerName(rest.slice(0, colonIdx));
    if (containerErr) return containerErr;
    const rdbPath = rest.slice(colonIdx + 1);
    if (!rdbPath.startsWith('/') || rdbPath.includes('\\')) {
      return 'Valkey Docker RDB path must start with "/".';
    }
    if (isForbiddenSystemDir(rdbPath)) {
      return 'Valkey Docker RDB path must not target protected system directories.';
    }
    return null;
  }
  if (trimmed.startsWith('systemd:')) {
    const rest = trimmed.slice('systemd:'.length);
    const colonIdx = rest.indexOf(':');
    if (colonIdx < 0) {
      return 'Valkey systemd target must use format systemd:<unit>:</abs/dump.rdb>.';
    }
    const unitErr = validateSystemdUnit(rest.slice(0, colonIdx));
    if (unitErr) return unitErr;
    const hostPath = rest.slice(colonIdx + 1);
    if (!isValidHostAbsPath(hostPath) || isForbiddenSystemDir(hostPath)) {
      return 'Valkey systemd path must be an allowed absolute RDB path.';
    }
    return null;
  }
  if (!isValidHostAbsPath(trimmed) || isForbiddenSystemDir(trimmed)) {
    return 'Valkey target must be an allowed absolute RDB path, systemd:<unit>:<path>, or docker:<container>:<path>.';
  }
  return null;
}

export function validateSecretRef(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return 'Secret reference is required (select a Vault secret or env:VAR_NAME).';
  if (trimmed.includes('://') || trimmed.includes('@')) {
    return 'Never paste raw DSNs or credentials here; use a Vault secret (vault:<uuid>) or env:VAR_NAME reference.';
  }
  if (isVaultSecretRef(trimmed)) {
    if (/^vault:0{8}-0{4}-0{4}-0{4}-0{12}$/i.test(trimmed)) {
      return 'Vault secret UUID must not be nil.';
    }
    return null;
  }
  if (!SECRET_REF_REGEX.test(trimmed) || trimmed.length > 132) {
    return 'Secret reference must be a Vault secret (vault:<uuid>) or strictly match ^env:[A-Z0-9_]+$ (e.g. env:PG_BACKUP_DSN).';
  }
  return null;
}

export function normalizeX25519PublicKeyToHex64(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.includes('BEGIN') || trimmed.includes('PRIVATE KEY')) {
    return null;
  }
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    const lower = trimmed.toLowerCase();
    return /^0{64}$/.test(lower) ? null : lower;
  }
  try {
    const normalized = trimmed.replace(/-/g, '+').replace(/_/g, '/');
    const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
    const bin = atob(`${normalized}${pad}`);
    if (bin.length !== 32) return null;
    let allZero = true;
    const hexChars: string[] = [];
    for (let i = 0; i < bin.length; i += 1) {
      const code = bin.charCodeAt(i);
      if (code !== 0) allZero = false;
      hexChars.push(code.toString(16).padStart(2, '0'));
    }
    return allZero ? null : hexChars.join('');
  } catch {
    return null;
  }
}

export function validateX25519KeyInput(raw: string, label = 'X25519 key'): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return `${label} is required.`;
  if (trimmed.includes('BEGIN') || trimmed.includes('PRIVATE KEY')) {
    return `${label} must be a raw 32-byte hex or base64 key (PEM blocks are rejected).`;
  }
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    return /^0{64}$/.test(trimmed) ? `${label} must not be all-zero.` : null;
  }
  try {
    const normalized = trimmed.replace(/-/g, '+').replace(/_/g, '/');
    const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
    const bin = atob(`${normalized}${pad}`);
    if (bin.length !== 32) return `${label} must decode to exactly 32 bytes (64 hex or base64).`;
    for (let i = 0; i < bin.length; i += 1) {
      if (bin.charCodeAt(i) !== 0) return null;
    }
    return `${label} must not be all-zero.`;
  } catch {
    return `${label} must be 64-char hex or base64 encoding 32 bytes.`;
  }
}

export function validateCronFiveFields(raw: string): string | null {
  const parts = raw.trim().split(/\s+/).filter(Boolean);
  return parts.length === 5 ? null : 'Cron schedule must have exactly 5 UTC fields (e.g. 0 2 * * *).';
}

export function validateDestUri(destKind: BackupDestKind, raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 512 || CONTROL_CHAR_REGEX.test(trimmed) || trimmed.split(/[/\\]/).some((s) => s === '..')) {
    return 'Destination URI/path is required and cannot contain "..".';
  }
  if (destKind === BACKUP_DEST_KIND.S3_WORM || destKind === BACKUP_DEST_KIND.S3_STANDARD) {
    const label = destKind === BACKUP_DEST_KIND.S3_WORM ? 'S3 WORM' : 'S3 Standard';
    if (!trimmed.startsWith('s3://')) return `${label} destination must start with s3://.`;
    const rest = trimmed.slice('s3://'.length);
    const bucket = rest.split('/')[0] ?? '';
    if (bucket.length < 3 || bucket.length > 63 || !/^[a-z0-9.-]+$/.test(bucket)) {
      return `${label} destination bucket name must be 3–63 lowercase characters.`;
    }
  }
  if (destKind === BACKUP_DEST_KIND.LOCAL_NFS) {
    if (trimmed.includes('://')) return 'Local NFS destination must be a filesystem path.';
    if (isForbiddenSystemDir(trimmed)) return 'Local NFS destination must not target protected system directories.';
  }
  return null;
}

export function validateTimeoutSecs(raw: string | number): string | null {
  const val = typeof raw === 'number' ? raw : Number(String(raw).trim());
  if (!Number.isInteger(val) || val < MIN_BACKUP_TIMEOUT_SECS || val > MAX_BACKUP_TIMEOUT_SECS) {
    return `Job timeout must be an integer between ${MIN_BACKUP_TIMEOUT_SECS} and ${MAX_BACKUP_TIMEOUT_SECS} seconds.`;
  }
  return null;
}

export function validateBwlimitKbps(raw: string | number | null | undefined): string | null {
  if (raw === null || raw === undefined) return null;
  const str = String(raw).trim();
  if (!str) return null;
  const val = Number(str);
  if (!Number.isInteger(val) || val < MIN_BACKUP_BWLIMIT_KBPS || val > MAX_BACKUP_BWLIMIT_KBPS) {
    return `Bandwidth limit must be between ${MIN_BACKUP_BWLIMIT_KBPS} and ${MAX_BACKUP_BWLIMIT_KBPS} kbps.`;
  }
  return null;
}

export function validateDriverOptions(driver: BackupDriver, opts: BackupDriverOptions): string | null {
  const supportsReplica = driverSupportsReplica(driver);
  if (opts.prefer_replica && !supportsReplica) {
    return `Replica preference is not supported for ${driver}.`;
  }
  if (opts.max_replica_lag_secs !== undefined && opts.max_replica_lag_secs !== null) {
    if (!supportsReplica) {
      return `Replica lag guard is not supported for ${driver}.`;
    }
    if (
      !Number.isInteger(opts.max_replica_lag_secs) ||
      opts.max_replica_lag_secs < 1 ||
      opts.max_replica_lag_secs > MAX_REPLICA_LAG_SECS
    ) {
      return `Max replica lag must be an integer between 1 and ${MAX_REPLICA_LAG_SECS} seconds.`;
    }
  }
  if (opts.mongo_oplog && driver !== BACKUP_DRIVER.MONGODB) {
    return 'MongoDB oplog capture is only supported for MongoDB policies.';
  }
  if ((opts.mysql_gtid_purged_off || opts.strip_definer) && driver !== BACKUP_DRIVER.MYSQL) {
    return 'GTID purged and DEFINER stripping options are only supported for MySQL policies.';
  }
  if (opts.docker_volume_name?.trim()) {
    if (driver !== BACKUP_DRIVER.VOLUME_DIR) {
      return 'Docker named volume option is only supported for volume_dir policies.';
    }
    const volErr = validateDockerVolumeName(opts.docker_volume_name);
    if (volErr) return volErr;
  }
  return null;
}

export function validateRetentionPolicy(spec: RetentionPolicySpec): string | null {
  for (const [label, bucket] of [
    ['Daily', spec.daily],
    ['Weekly', spec.weekly],
    ['Monthly', spec.monthly],
  ] as const) {
    if (bucket !== undefined && bucket !== null) {
      if (!Number.isInteger(bucket) || bucket < 1 || bucket > MAX_GFS_RETENTION_COUNT) {
        return `${label} GFS retention count must be between 1 and ${MAX_GFS_RETENTION_COUNT}.`;
      }
    }
  }
  if (spec.min_free_bytes !== undefined && spec.min_free_bytes !== null) {
    if (!Number.isInteger(spec.min_free_bytes) || spec.min_free_bytes < 1 || spec.min_free_bytes > MAX_MIN_FREE_BYTES) {
      return `Minimum free disk bytes must be between 1 and ${MAX_MIN_FREE_BYTES}.`;
    }
  }
  return null;
}

export function validateOptionalUuid(raw: string, label = 'Approval request ID'): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  return BACKUP_UUID_REGEX.test(trimmed) ? null : `${label} must be a valid UUID.`;
}

export async function listBackupPolicies(
  filter: ListBackupPoliciesFilter = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<BackupPolicyDto[]>> {
  const params = new URLSearchParams();
  if (filter.cursor) params.set('cursor', filter.cursor);
  params.set('limit', String(Math.min(100, Math.max(1, filter.limit ?? 100))));
  if (filter.node_id) params.set('node_id', filter.node_id);
  if (filter.enabled !== undefined) params.set('enabled', String(filter.enabled));
  return apiClient.request<BackupPolicyDto[]>(`/api/v1/backups/policies?${params.toString()}`, { method: 'GET', signal });
}

function resolvePolicyCallOpts(
  signalOrOpts?: AbortSignal | BackupPolicyCallOptions,
): BackupPolicyCallOptions {
  if (!signalOrOpts) return {};
  if (typeof AbortSignal !== 'undefined' && signalOrOpts instanceof AbortSignal) {
    return { signal: signalOrOpts };
  }
  if ('aborted' in signalOrOpts) {
    return { signal: signalOrOpts as AbortSignal };
  }
  return signalOrOpts as BackupPolicyCallOptions;
}

export async function getBackupPolicy(
  id: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<BackupPolicyDto>> {
  return apiClient.request<BackupPolicyDto>(`/api/v1/backups/policies/${encodeURIComponent(id)}`, {
    method: 'GET',
    signal,
  });
}

export async function createBackupPolicy(
  payload: CreateBackupPolicyRequest,
  signalOrOpts?: AbortSignal | BackupPolicyCallOptions,
): Promise<ApiEnvelope<BackupPolicyDto>> {
  const opts = resolvePolicyCallOpts(signalOrOpts);
  const isEtcd = payload.driver === BACKUP_DRIVER.ETCD;
  return apiClient.request<BackupPolicyDto>('/api/v1/backups/policies', {
    method: 'POST',
    body: JSON.stringify(payload),
    signal: opts.signal,
    ...(opts.stepUpToken ? { stepUpToken: opts.stepUpToken } : {}),
    ...(opts.approvalRequestId?.trim() ? { approvalRequestId: opts.approvalRequestId.trim() } : {}),
    ...(isEtcd
      ? {
          stepUpAction: ACTION_BACKUP_ETCD_POLICY_MUTATE,
          stepUpTargetId: payload.node_id,
          stepUpSummary: `Create etcd Backup Policy (${payload.name})`,
        }
      : {}),
  });
}

export async function updateBackupPolicy(
  id: string,
  payload: UpdateBackupPolicyRequest,
  signalOrOpts?: AbortSignal | BackupPolicyCallOptions,
): Promise<ApiEnvelope<BackupPolicyDto>> {
  const opts = resolvePolicyCallOpts(signalOrOpts);
  const isEtcd = payload.driver === BACKUP_DRIVER.ETCD;
  return apiClient.request<BackupPolicyDto>(`/api/v1/backups/policies/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(payload),
    signal: opts.signal,
    ...(opts.stepUpToken ? { stepUpToken: opts.stepUpToken } : {}),
    ...(opts.approvalRequestId?.trim() ? { approvalRequestId: opts.approvalRequestId.trim() } : {}),
    ...(isEtcd
      ? {
          stepUpAction: ACTION_BACKUP_ETCD_POLICY_MUTATE,
          stepUpTargetId: id,
          stepUpSummary: `Update etcd Backup Policy (${payload.name ?? id.slice(0, 8)})`,
        }
      : {}),
  });
}

export async function deleteBackupPolicy(
  id: string,
  stepUpToken?: string,
): Promise<ApiEnvelope<{ deleted: boolean; id: string }>> {
  return apiClient.request<{ deleted: boolean; id: string }>(
    `/api/v1/backups/policies/${encodeURIComponent(id)}`,
    { method: 'DELETE', stepUpToken, stepUpAction: 'backup_policy.delete', stepUpTargetId: id },
  );
}

export async function triggerBackupPolicy(id: string): Promise<ApiEnvelope<BackupRunDto>> {
  return apiClient.request<BackupRunDto>(`/api/v1/backups/policies/${encodeURIComponent(id)}/trigger`, {
    method: 'POST',
  });
}

export async function listBackupRuns(
  filter: ListBackupRunsFilter = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<BackupRunDto[]>> {
  const params = new URLSearchParams();
  if (filter.cursor) params.set('cursor', filter.cursor);
  params.set('limit', String(Math.min(100, Math.max(1, filter.limit ?? 100))));
  if (filter.policy_id) params.set('policy_id', filter.policy_id);
  if (filter.node_id) params.set('node_id', filter.node_id);
  if (filter.status) params.set('status', filter.status);
  if (filter.trigger_kind) params.set('trigger_kind', filter.trigger_kind);
  return apiClient.request<BackupRunDto[]>(`/api/v1/backups/runs?${params.toString()}`, { method: 'GET', signal });
}

export async function getBackupRun(id: string, signal?: AbortSignal): Promise<ApiEnvelope<BackupRunDto>> {
  return apiClient.request<BackupRunDto>(`/api/v1/backups/runs/${encodeURIComponent(id)}`, {
    method: 'GET',
    signal,
  });
}

export async function verifyBackupRun(id: string): Promise<ApiEnvelope<VerifyRunResponse>> {
  return apiClient.request<VerifyRunResponse>(`/api/v1/backups/runs/${encodeURIComponent(id)}/verify`, {
    method: 'POST',
  });
}

export async function restoreBackupRun(
  id: string,
  payload: RestoreSubmission,
  stepUpToken?: string,
  approvalRequestId?: string,
): Promise<ApiEnvelope<RestoreRunResponse>> {
  return apiClient.request<RestoreRunResponse>(`/api/v1/backups/runs/${encodeURIComponent(id)}/restore`, {
    method: 'POST',
    body: JSON.stringify(payload),
    stepUpToken,
    approvalRequestId,
    stepUpAction: 'backup.restore',
    stepUpTargetId: id,
  });
}

export async function rollbackBackupRun(
  id: string,
  payload: RollbackSubmission,
  stepUpToken?: string,
  approvalRequestId?: string,
): Promise<ApiEnvelope<RestoreRunResponse>> {
  return apiClient.request<RestoreRunResponse>(`/api/v1/backups/runs/${encodeURIComponent(id)}/rollback`, {
    method: 'POST',
    body: JSON.stringify(payload),
    stepUpToken,
    approvalRequestId,
    stepUpAction: 'backup.rollback',
    stepUpTargetId: id,
  });
}

export async function getBackupStorageSummary(
  signal?: AbortSignal,
): Promise<ApiEnvelope<BackupStorageSummaryDto>> {
  return apiClient.request<BackupStorageSummaryDto>('/api/v1/backups/storage/summary', {
    method: 'GET',
    signal,
  });
}
