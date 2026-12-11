import { ApiError, apiClient, type ApiEnvelope } from '@/api/client';

export const ACTION_HOST_PROCESS_SIGNAL = 'host.process_signal';
export const ACTION_HOST_FIREWALL_MUTATE = 'host.firewall_mutate';
export const ACTION_HOST_PACKAGES_MUTATE = 'host.packages_mutate';
export const ACTION_HOST_CRON_MUTATE = 'host.cron_mutate';
export const ACTION_HOST_NGINX_MUTATE = 'host.nginx_mutate';

export const DEFAULT_NGINX_CLIENT_MAX_BODY_SIZE_MB = 64;
export const MIN_NGINX_CLIENT_MAX_BODY_SIZE_MB = 1;
export const MAX_NGINX_CLIENT_MAX_BODY_SIZE_MB = 1024;
export const MAX_NGINX_SERVER_NAMES = 16;
export const MIN_NGINX_RATE_LIMIT_RPS = 1;
export const MAX_NGINX_RATE_LIMIT_RPS = 100_000;
export const AGENT_ALLOW_CERTBOT_ENV = 'AGENT_ALLOW_CERTBOT';

export const MAX_APT_UPGRADE_PACKAGES = 50;
export const MAX_NGINX_VHOST_BYTES = 256 * 1024;
export const PROTECTED_FIREWALL_TCP_PORTS = [22, 443, 8080, 8443] as const;

export const SYSOPS_PANEL = {
  FIREWALL: 'firewall',
  PACKAGES: 'packages',
  SCHEDULES: 'schedules',
  NGINX: 'nginx',
} as const;

export type SysOpsPanelKind = (typeof SYSOPS_PANEL)[keyof typeof SYSOPS_PANEL];

export const HOST_PROCESS_SIGNAL = {
  SIGTERM: 'SIGTERM',
  SIGKILL: 'SIGKILL',
  SIGHUP: 'SIGHUP',
  SIGINT: 'SIGINT',
  SIGUSR1: 'SIGUSR1',
  SIGUSR2: 'SIGUSR2',
} as const;

export type HostProcessSignal =
  (typeof HOST_PROCESS_SIGNAL)[keyof typeof HOST_PROCESS_SIGNAL];

export const FIREWALL_BACKEND = {
  UFW: 'ufw',
  NFTABLES: 'nftables',
  IPTABLES: 'iptables',
  NONE: 'none',
} as const;

export type FirewallBackend =
  (typeof FIREWALL_BACKEND)[keyof typeof FIREWALL_BACKEND];

export const FIREWALL_ACTION = {
  ALLOW: 'allow',
  DENY: 'deny',
  REJECT: 'reject',
  LIMIT: 'limit',
} as const;

export type FirewallRuleAction =
  (typeof FIREWALL_ACTION)[keyof typeof FIREWALL_ACTION];

export const FIREWALL_DIRECTION = {
  IN: 'in',
  OUT: 'out',
} as const;

export type FirewallDirection =
  (typeof FIREWALL_DIRECTION)[keyof typeof FIREWALL_DIRECTION];

export const FIREWALL_PROTOCOL = {
  TCP: 'tcp',
  UDP: 'udp',
  ANY: 'any',
} as const;

export type FirewallProtocol =
  (typeof FIREWALL_PROTOCOL)[keyof typeof FIREWALL_PROTOCOL];

export const APT_UPGRADE_MODE = {
  SECURITY_ONLY: 'security_only',
  SELECTED_PACKAGES: 'selected_packages',
} as const;

export type AptUpgradeMode =
  (typeof APT_UPGRADE_MODE)[keyof typeof APT_UPGRADE_MODE];

export const NGINX_LAYOUT = {
  SITES_AVAILABLE: 'sites_available',
  CONF_D: 'conf_d',
} as const;

export type NginxVhostLayout =
  (typeof NGINX_LAYOUT)[keyof typeof NGINX_LAYOUT];

export const NGINX_CHANGE_KIND = {
  CREATE: 'create',
  UPDATE: 'update',
  ENABLE: 'enable',
  DISABLE: 'disable',
  DELETE: 'delete',
  ROLLBACK: 'rollback',
} as const;

export type NginxRevisionChangeKind =
  (typeof NGINX_CHANGE_KIND)[keyof typeof NGINX_CHANGE_KIND];

export const NGINX_STORED_REVISION_KIND = {
  APPLY: 'apply',
  ROLLBACK: 'rollback',
  DELETE: 'delete',
  SNAPSHOT: 'snapshot',
} as const;

export type NginxStoredRevisionKind =
  (typeof NGINX_STORED_REVISION_KIND)[keyof typeof NGINX_STORED_REVISION_KIND];

export const NGINX_CERT_HEALTH = {
  OK: 'ok',
  EXPIRING_SOON: 'expiring_soon',
  CRITICAL: 'critical',
  EXPIRED: 'expired',
  INVALID: 'invalid',
  MISSING: 'missing',
} as const;

export type NginxCertHealthStatus =
  (typeof NGINX_CERT_HEALTH)[keyof typeof NGINX_CERT_HEALTH];

export interface SignalHostProcessPayload {
  expected_start_time_ticks: number;
  signal: HostProcessSignal;
}

export interface HostProcessSignaledDto {
  pid: number;
  name: string;
  signal: HostProcessSignal;
  start_time_ticks: number;
  signaled_at: string;
}

export interface FirewallRuleDto {
  number?: number | null;
  action: FirewallRuleAction;
  direction: FirewallDirection;
  protocol: FirewallProtocol;
  port_spec: string;
  from: string;
  to?: string | null;
  interface?: string | null;
  v6: boolean;
  comment?: string | null;
  raw: string;
  rule_fingerprint: string;
  protected: boolean;
}

export interface HostFirewallSnapshot {
  checked_at: string;
  backend: FirewallBackend;
  active: boolean;
  writable: boolean;
  default_incoming?: string | null;
  default_outgoing?: string | null;
  protected_tcp_ports: number[];
  rules: FirewallRuleDto[];
  raw_ruleset?: string | null;
  truncated: boolean;
}

export interface AddFirewallRuleRequest {
  action: FirewallRuleAction;
  direction: FirewallDirection;
  protocol: FirewallProtocol;
  port_spec: string;
  from_cidr?: string | null;
  comment?: string | null;
}

export interface FirewallRuleMutatedDto {
  backend: FirewallBackend;
  summary: string;
  output: string;
  snapshot: HostFirewallSnapshot;
}

export interface HostPackageUpdateDto {
  name: string;
  current_version: string;
  candidate_version: string;
  arch: string;
  suite: string;
  is_security: boolean;
}

export interface HostPackagesSnapshot {
  checked_at: string;
  apt_available: boolean;
  upgradable: HostPackageUpdateDto[];
  total_upgradable: number;
  security_upgradable: number;
  truncated: boolean;
  reboot_required: boolean;
  reboot_required_pkgs: string[];
}

export interface UpgradeHostPackagesRequest {
  mode: AptUpgradeMode;
  packages: string[];
}

export interface HostPackagesOpResultDto {
  mode?: AptUpgradeMode | null;
  upgraded_packages: string[];
  exit_code: number;
  duration_ms: number;
  output: string;
  output_truncated: boolean;
  reboot_required: boolean;
  snapshot: HostPackagesSnapshot;
}

export interface SystemdTimerDto {
  unit: string;
  activates: string;
  next_run?: string | null;
  left?: string | null;
  last_run?: string | null;
  passed?: string | null;
}

export interface CronJobDto {
  source_file: string;
  slug?: string | null;
  managed: boolean;
  enabled: boolean;
  schedule: string;
  user: string;
  command: string;
  comment?: string | null;
}

export interface HostSchedulesSnapshot {
  checked_at: string;
  timers: SystemdTimerDto[];
  cron_jobs: CronJobDto[];
  timers_truncated: boolean;
  cron_truncated: boolean;
}

export interface UpsertManagedCronRequest {
  schedule: string;
  user: string;
  command: string;
  enabled: boolean;
  comment?: string | null;
}

export interface ManagedCronJobDto {
  slug: string;
  file_path: string;
  schedule: string;
  user: string;
  command: string;
  enabled: boolean;
  comment?: string | null;
  sha256: string;
  updated_at: string;
}

export interface DeleteManagedCronResponse {
  slug: string;
  deleted: boolean;
  message: string;
  detail?: string | null;
}

export interface NginxCertStatusDto {
  cert_path: string;
  subject?: string | null;
  not_after?: string | null;
  days_remaining?: number | null;
  status: NginxCertHealthStatus;
}

export interface NginxVhostSummaryDto {
  name: string;
  layout: NginxVhostLayout;
  path: string;
  enabled: boolean;
  size_bytes: number;
  sha256: string;
  server_names: string[];
  listens: string[];
  proxy_passes: string[];
  ssl_certs: NginxCertStatusDto[];
  modified_at?: string | null;
}

export interface HostNginxSnapshot {
  checked_at: string;
  installed: boolean;
  active: boolean;
  version?: string | null;
  layout: NginxVhostLayout;
  vhosts: NginxVhostSummaryDto[];
  truncated: boolean;
}

export interface HostNginxVhostContentDto {
  name: string;
  layout: NginxVhostLayout;
  path: string;
  enabled: boolean;
  content: string;
  sha256: string;
  size_bytes: number;
  server_names: string[];
  listens: string[];
  proxy_passes: string[];
  ssl_certs: NginxCertStatusDto[];
}

export interface ApplyHostNginxVhostRequest {
  name: string;
  layout?: NginxVhostLayout | null;
  content: string;
  enabled: boolean;
  expected_sha256?: string | null;
}

export interface HostNginxVhostAppliedDto {
  name: string;
  layout: NginxVhostLayout;
  path: string;
  enabled: boolean;
  change_kind: NginxRevisionChangeKind;
  sha256: string;
  previous_sha256?: string | null;
  bytes_written: number;
  test_output: string;
  reloaded: boolean;
  applied_at: string;
}

export interface HostNginxVhostDeletedDto {
  name: string;
  layout: NginxVhostLayout;
  path: string;
  previous_sha256: string;
  test_output: string;
  reloaded: boolean;
  deleted_at: string;
}

export interface NginxVhostApplyResponse {
  revision_id: string;
  revision_num: number;
  revision_change_kind: NginxStoredRevisionKind;
  restored_from_revision_id?: string | null;
  applied: HostNginxVhostAppliedDto;
}

export interface NginxVhostDeleteResponse {
  revision_id: string;
  revision_num: number;
  snapshot_revision_id?: string | null;
  deleted: HostNginxVhostDeletedDto;
}

export interface NginxRevisionSummaryDto {
  id: string;
  workspace_id: string;
  node_id: string;
  layout: NginxVhostLayout;
  vhost_name: string;
  revision_num: number;
  change_kind: NginxStoredRevisionKind;
  enabled: boolean;
  content_sha256: string;
  actor_user_id?: string | null;
  restored_from_revision_id?: string | null;
  created_at: string;
  content_bytes: number;
}

export interface NginxRevisionDetailDto {
  id: string;
  workspace_id: string;
  node_id: string;
  layout: NginxVhostLayout;
  vhost_name: string;
  revision_num: number;
  change_kind: NginxStoredRevisionKind;
  enabled: boolean;
  content_sha256: string;
  actor_user_id?: string | null;
  restored_from_revision_id?: string | null;
  created_at: string;
  content_utf8: string;
}

export interface NginxConfigTestFailedDetails {
  name: string;
  layout: string;
  path: string;
  exit_code: number;
  nginx_test_stderr: string;
  rolled_back: boolean;
  restore_error: string | null;
}

export interface NginxReverseProxySpec {
  vhost_filename: string;
  server_names: string[];
  upstream_url: string;
  enable_websocket: boolean;
  client_max_body_size_mb: number;
  force_https_redirect: boolean;
  enable_tls: boolean;
  ssl_cert_path?: string | null;
  ssl_key_path?: string | null;
  extra_security_headers: boolean;
  rate_limit_rps?: number | null;
}

export interface NginxWizardPreviewResponse {
  vhost_filename: string;
  rendered_config?: string;
  content?: string;
  sha256?: string;
}

export type NginxWizardApplyRequest = NginxReverseProxySpec;

export interface IssueNginxTlsCertRequest {
  domain: string;
  email: string;
  staging: boolean;
}

export interface IssueNginxTlsCertResult {
  domain: string;
  cert_path: string;
  key_path: string;
  output: string;
  renewed: boolean;
}

export interface SysOpsMutationOptions {
  stepUpToken?: string;
  approvalRequestId?: string;
  signal?: AbortSignal;
}

export interface HostListeningPortWithProcessDto {
  protocol: string;
  bind_addr: string;
  port: number;
  inode: number;
  pid?: number | null;
  process_name?: string | null;
}

export function formatListeningSocketOwner(lp: HostListeningPortWithProcessDto): string {
  const proc = lp.process_name?.trim();
  const hasPid = typeof lp.pid === 'number' && Number.isFinite(lp.pid) && lp.pid > 0;
  if (proc && hasPid) {
    return `${proc} (PID ${lp.pid})`;
  }
  if (proc) {
    return proc;
  }
  if (hasPid) {
    return `PID ${lp.pid}`;
  }
  return `inode ${lp.inode}`;
}

const PROTECTED_PROCESS_NAMES = new Set([
  'init',
  'systemd',
  'sshd',
  'dbus-daemon',
  'dbus-broker',
  'k8s-agent',
  'kthreadd',
]);

function matchesProtectedBinaryName(raw: string): boolean {
  const lower = raw.trim().toLowerCase();
  if (!lower) return false;
  return (
    PROTECTED_PROCESS_NAMES.has(lower) ||
    lower.startsWith('k8s-agent') ||
    lower.startsWith('systemd') ||
    lower.startsWith('openssh') ||
    lower.startsWith('dbus-') ||
    lower.startsWith('sshd')
  );
}

function extractCmdlineBinaryBasename(cmdline?: string | null): string {
  const trimmed = cmdline?.trim() ?? '';
  if (!trimmed) return '';
  const firstToken = trimmed.split(/\s+/)[0] ?? '';
  const cleaned = firstToken.replace(/^[-(\[]+/, '').replace(/[:)\]]+$/, '');
  const slashIdx = cleaned.lastIndexOf('/');
  return slashIdx >= 0 ? cleaned.slice(slashIdx + 1) : cleaned;
}

export function isProtectedProcessClient(proc: {
  pid: number;
  name: string;
  cmdline?: string | null;
}): boolean {
  if (proc.pid <= 2) return true;
  if (matchesProtectedBinaryName(proc.name)) return true;
  const basename = extractCmdlineBinaryBasename(proc.cmdline);
  return basename ? matchesProtectedBinaryName(basename) : false;
}

export function extractNginxTestFailure(err: unknown): NginxConfigTestFailedDetails | null {
  if (!(err instanceof ApiError) || !err.details || typeof err.details !== 'object') {
    return null;
  }
  const d = err.details;
  if (typeof d.nginx_test_stderr !== 'string') {
    return null;
  }
  return {
    name: typeof d.name === 'string' ? d.name : '',
    layout: typeof d.layout === 'string' ? d.layout : '',
    path: typeof d.path === 'string' ? d.path : '',
    exit_code: typeof d.exit_code === 'number' ? d.exit_code : 1,
    nginx_test_stderr: d.nginx_test_stderr,
    rolled_back: Boolean(d.rolled_back),
    restore_error: typeof d.restore_error === 'string' ? d.restore_error : null,
  };
}

export function parseFirewallPortRange(raw: string): [number, number] | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 11 || trimmed.startsWith('-')) return null;
  if (trimmed.includes(':')) {
    const parts = trimmed.split(':');
    if (parts.length !== 2 || !/^\d+$/.test(parts[0]) || !/^\d+$/.test(parts[1])) return null;
    const start = Number.parseInt(parts[0], 10);
    const end = Number.parseInt(parts[1], 10);
    if (start < 1 || end < 1 || start > 65535 || end > 65535 || start > end) return null;
    return [start, end];
  }
  if (!/^\d+$/.test(trimmed)) return null;
  const port = Number.parseInt(trimmed, 10);
  if (port < 1 || port > 65535) return null;
  return [port, port];
}

export function validateFirewallPortSpecClient(
  raw: string,
  protocol?: FirewallProtocol,
): string | null {
  const range = parseFirewallPortRange(raw);
  if (!range) {
    return 'Port must be a single port (1-65535) or inclusive range (start:end).';
  }
  if (range[0] !== range[1] && protocol === FIREWALL_PROTOCOL.ANY) {
    return 'Port ranges require explicit TCP or UDP protocol.';
  }
  return null;
}

export function findOverlappingProtectedPort(
  rawPortSpec: string,
  protocol: FirewallProtocol,
  protectedPorts: readonly number[] = PROTECTED_FIREWALL_TCP_PORTS,
): number | null {
  if (protocol !== FIREWALL_PROTOCOL.TCP && protocol !== FIREWALL_PROTOCOL.ANY) {
    return null;
  }
  const range = parseFirewallPortRange(rawPortSpec);
  if (!range) return null;
  return protectedPorts.find((p) => p >= range[0] && p <= range[1]) ?? null;
}

const IPV4_RE =
  /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

function isValidIpv6Candidate(raw: string): boolean {
  if (!raw.includes(':') || raw.length > 45 || !/^[0-9a-fA-F:]+$/.test(raw)) return false;
  if (raw.includes(':::')) return false;
  const halves = raw.split('::');
  if (halves.length > 2) return false;
  const groups = halves
    .flatMap((h) => (h === '' ? [] : h.split(':')))
    .filter((g) => g.length > 0);
  if (groups.some((g) => g.length > 4)) return false;
  return halves.length === 2 ? groups.length < 8 : groups.length === 8;
}

export function validateFirewallSourceCidrClient(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (trimmed.length > 64 || trimmed.startsWith('-') || /[\s\x00-\x1f\x7f]/.test(trimmed)) {
    return "Source CIDR must be 'any', a valid IP address, or CIDR.";
  }
  if (trimmed.toLowerCase() === 'any') return null;
  const slashIdx = trimmed.indexOf('/');
  if (slashIdx === -1) {
    return IPV4_RE.test(trimmed) || isValidIpv6Candidate(trimmed)
      ? null
      : 'Invalid IP address in source CIDR.';
  }
  const ip = trimmed.slice(0, slashIdx);
  const prefixRaw = trimmed.slice(slashIdx + 1);
  if (!/^\d+$/.test(prefixRaw)) return 'Invalid CIDR prefix length.';
  const prefix = Number.parseInt(prefixRaw, 10);
  if (IPV4_RE.test(ip)) {
    return prefix <= 32 ? null : 'IPv4 CIDR prefix must be 0-32.';
  }
  if (isValidIpv6Candidate(ip)) {
    return prefix <= 128 ? null : 'IPv6 CIDR prefix must be 0-128.';
  }
  return 'Invalid IP address in source CIDR.';
}

export function validateFirewallCommentClient(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (trimmed.length > 128) return 'Comment must be 128 characters or fewer.';
  if (/[^\x20-\x7e]|['"`$;|&\\]/.test(trimmed)) {
    return 'Comment contains disallowed quote or shell characters.';
  }
  return null;
}

export function validateCronSlugClient(raw: string): string | null {
  const trimmed = raw.trim();
  if (!/^[a-z0-9][a-z0-9-]{0,47}$/.test(trimmed)) {
    return 'Slug must match lowercase letters, digits, and hyphens (1-48 chars, no dots).';
  }
  return null;
}

export function validateCronUsernameClient(raw: string): string | null {
  const trimmed = raw.trim();
  if (!/^[a-z_][a-z0-9_-]{0,31}$/.test(trimmed)) {
    return 'Username must match POSIX format (e.g. root, www-data).';
  }
  return null;
}

export function validateCronCommandClient(raw: string): string | null {
  if (!raw.trim() || raw.length > 1024) {
    return 'Command must be 1-1024 non-blank characters.';
  }
  if (/[\x00-\x1f\x7f]/.test(raw)) {
    return 'Command must be a single line without control characters.';
  }
  let escaped = false;
  for (const ch of raw) {
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === '\\') {
      escaped = true;
    } else if (ch === '%') {
      return "Unescaped '%' in cron commands acts as newline; escape as '\\%'.";
    }
  }
  return null;
}

const CRON_MONTH_NAMES: Record<string, number> = {
  jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6,
  jul: 7, aug: 8, sep: 9, oct: 10, nov: 11, dec: 12,
};
const CRON_DOW_NAMES: Record<string, number> = {
  sun: 0, mon: 1, tue: 2, wed: 3, thu: 4, fri: 5, sat: 6,
};

function parseCronAtom(
  atom: string,
  min: number,
  max: number,
  names?: Record<string, number>,
): number | null {
  if (!atom) return null;
  if (/^\d+$/.test(atom)) {
    const val = Number.parseInt(atom, 10);
    return val >= min && val <= max ? val : null;
  }
  if (names) {
    const mapped = names[atom.toLowerCase()];
    return mapped !== undefined ? mapped : null;
  }
  return null;
}

function validateCronField(
  field: string,
  min: number,
  max: number,
  names?: Record<string, number>,
): boolean {
  const items = field.split(',');
  if (items.length === 0 || items.length > 32) return false;
  const maxStep = max - min + 1;
  for (const item of items) {
    if (!item) return false;
    const slashParts = item.split('/');
    if (slashParts.length > 2) return false;
    const [base, stepStr] = slashParts;
    if (stepStr !== undefined) {
      if (!/^\d+$/.test(stepStr)) return false;
      const step = Number.parseInt(stepStr, 10);
      if (step < 1 || step > maxStep) return false;
    }
    if (base === '*') continue;
    if (base.includes('-')) {
      const rangeParts = base.split('-');
      if (rangeParts.length !== 2) return false;
      const start = parseCronAtom(rangeParts[0], min, max, names);
      const end = parseCronAtom(rangeParts[1], min, max, names);
      if (start === null || end === null || start > end) return false;
    } else {
      if (stepStr !== undefined) return false;
      if (parseCronAtom(base, min, max, names) === null) return false;
    }
  }
  return true;
}

export function validateCronScheduleClient(raw: string): string | null {
  if (/[\x00-\x1f\x7f]/.test(raw)) {
    return 'Schedule must not contain newlines or control characters.';
  }
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 128) {
    return 'Schedule must be a 5-field cron expression (minute hour dom month dow).';
  }
  const fields = trimmed.split(/\s+/);
  if (fields.length !== 5) {
    return 'Schedule must have exactly 5 fields (minute hour dom month dow).';
  }
  const ok =
    validateCronField(fields[0], 0, 59) &&
    validateCronField(fields[1], 0, 23) &&
    validateCronField(fields[2], 1, 31) &&
    validateCronField(fields[3], 1, 12, CRON_MONTH_NAMES) &&
    validateCronField(fields[4], 0, 7, CRON_DOW_NAMES);
  return ok ? null : 'Invalid 5-field cron expression.';
}

export function validateNginxVhostForLayoutClient(
  name: string,
  layout?: NginxVhostLayout | null,
): string | null {
  const trimmed = name.trim();
  if (
    !trimmed ||
    trimmed.length > 128 ||
    trimmed.startsWith('.') ||
    trimmed.includes('..') ||
    trimmed.includes('/') ||
    trimmed.includes('\\') ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(trimmed)
  ) {
    return 'Vhost name must start with alphanumeric and use only letters, digits, ., _, or -.';
  }
  if (layout === NGINX_LAYOUT.CONF_D && !trimmed.endsWith('.conf')) {
    return 'Nginx conf.d vhost files must end with .conf.';
  }
  return null;
}

export function buildProcessSignalApprovalPayload(
  nodeId: string,
  pid: number,
  expectedStartTimeTicks: number,
  signal: HostProcessSignal,
): Record<string, unknown> {
  return {
    op: 'signal',
    node_id: nodeId,
    pid,
    expected_start_time_ticks: expectedStartTimeTicks,
    signal,
  };
}

export function buildFirewallAddApprovalPayload(
  nodeId: string,
  req: AddFirewallRuleRequest,
): Record<string, unknown> {
  const fromCidr = req.from_cidr?.trim() || null;
  const comment = req.comment?.trim() || null;
  return {
    op: 'add',
    node_id: nodeId,
    action: req.action,
    direction: req.direction,
    protocol: req.protocol,
    port_spec: req.port_spec.trim(),
    from_cidr: fromCidr,
    comment,
  };
}

export function buildFirewallDeleteApprovalPayload(
  nodeId: string,
  ruleNumber: number,
  expectedRuleFingerprint: string,
): Record<string, unknown> {
  return {
    op: 'delete',
    node_id: nodeId,
    rule_number: ruleNumber,
    expected_rule_fingerprint: expectedRuleFingerprint.trim(),
  };
}

export function buildPackagesRefreshApprovalPayload(nodeId: string): Record<string, unknown> {
  return {
    op: 'refresh',
    node_id: nodeId,
  };
}

export function buildPackagesUpgradeApprovalPayload(
  nodeId: string,
  mode: AptUpgradeMode,
  packages: string[],
): Record<string, unknown> {
  return {
    op: 'upgrade',
    node_id: nodeId,
    mode,
    packages: mode === APT_UPGRADE_MODE.SECURITY_ONLY ? [] : [...packages],
  };
}

export function buildCronUpsertApprovalPayload(
  nodeId: string,
  opts: {
    slug: string;
    schedule: string;
    user: string;
    commandSha256: string;
    enabled: boolean;
    comment?: string | null;
  },
): Record<string, unknown> {
  return {
    op: 'upsert',
    node_id: nodeId,
    slug: opts.slug.trim(),
    schedule: opts.schedule.trim(),
    user: opts.user.trim(),
    command_sha256: opts.commandSha256,
    enabled: Boolean(opts.enabled),
    comment: opts.comment?.trim() || null,
  };
}

export function buildCronDeleteApprovalPayload(
  nodeId: string,
  slug: string,
): Record<string, unknown> {
  return {
    op: 'delete',
    node_id: nodeId,
    slug: slug.trim(),
  };
}

export function buildNginxApplyApprovalPayload(
  nodeId: string,
  opts: {
    name: string;
    layout?: NginxVhostLayout | null;
    enabled: boolean;
    contentSha256: string;
    expectedSha256?: string | null;
  },
): Record<string, unknown> {
  return {
    op: 'apply',
    node_id: nodeId,
    name: opts.name.trim(),
    layout: opts.layout ?? null,
    enabled: Boolean(opts.enabled),
    content_sha256: opts.contentSha256,
    expected_sha256: opts.expectedSha256?.trim() || null,
  };
}

export function buildNginxDeleteApprovalPayload(
  nodeId: string,
  name: string,
  layout: NginxVhostLayout,
  expectedSha256?: string | null,
): Record<string, unknown> {
  return {
    op: 'delete',
    node_id: nodeId,
    name: name.trim(),
    layout,
    expected_sha256: expectedSha256?.trim() || null,
  };
}

export function buildNginxRollbackApprovalPayload(
  nodeId: string,
  opts: {
    revisionId: string;
    vhostName: string;
    layout: NginxVhostLayout;
    contentSha256: string;
  },
): Record<string, unknown> {
  return {
    op: 'rollback',
    node_id: nodeId,
    revision_id: opts.revisionId.trim(),
    vhost_name: opts.vhostName.trim(),
    layout: opts.layout,
    content_sha256: opts.contentSha256.trim(),
  };
}

// 1. Process Signal
export async function signalHostProcess(
  nodeId: string,
  pid: number,
  payload: SignalHostProcessPayload,
  opts?: SysOpsMutationOptions,
): Promise<ApiEnvelope<HostProcessSignaledDto>> {
  return apiClient.request<HostProcessSignaledDto>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/processes/${encodeURIComponent(String(pid))}/signal`,
    {
      method: 'POST',
      body: JSON.stringify(payload),
      signal: opts?.signal,
      stepUpToken: opts?.stepUpToken,
      approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
      stepUpAction: ACTION_HOST_PROCESS_SIGNAL,
      stepUpTargetId: nodeId,
      stepUpSummary: `Send ${payload.signal} to PID ${pid}`,
    },
  );
}

// 2-4. Firewall
export async function inspectHostFirewall(
  nodeId: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<HostFirewallSnapshot>> {
  return apiClient.request<HostFirewallSnapshot>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/firewall`,
    { method: 'GET', signal },
  );
}

export async function addHostFirewallRule(
  nodeId: string,
  req: AddFirewallRuleRequest,
  opts?: SysOpsMutationOptions,
): Promise<ApiEnvelope<FirewallRuleMutatedDto>> {
  const fromCidr = req.from_cidr?.trim();
  const comment = req.comment?.trim();
  const body: Record<string, unknown> = {
    action: req.action,
    direction: req.direction,
    protocol: req.protocol,
    port_spec: req.port_spec.trim(),
    ...(fromCidr ? { from_cidr: fromCidr } : {}),
    ...(comment ? { comment } : {}),
  };
  return apiClient.request<FirewallRuleMutatedDto>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/firewall/rules`,
    {
      method: 'POST',
      body: JSON.stringify(body),
      signal: opts?.signal,
      stepUpToken: opts?.stepUpToken,
      approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
      stepUpAction: ACTION_HOST_FIREWALL_MUTATE,
      stepUpTargetId: nodeId,
      stepUpSummary: `Add Firewall Rule (${req.action} ${req.port_spec.trim()}/${req.protocol})`,
    },
  );
}

export async function deleteHostFirewallRule(
  nodeId: string,
  ruleNumber: number,
  expectedRuleFingerprint: string,
  opts?: SysOpsMutationOptions,
): Promise<ApiEnvelope<FirewallRuleMutatedDto>> {
  const params = new URLSearchParams({
    expected_rule_fingerprint: expectedRuleFingerprint.trim(),
  });
  return apiClient.request<FirewallRuleMutatedDto>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/firewall/rules/${encodeURIComponent(String(ruleNumber))}?${params.toString()}`,
    {
      method: 'DELETE',
      signal: opts?.signal,
      stepUpToken: opts?.stepUpToken,
      approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
      stepUpAction: ACTION_HOST_FIREWALL_MUTATE,
      stepUpTargetId: nodeId,
      stepUpSummary: `Delete Firewall Rule #${ruleNumber}`,
    },
  );
}

// 5-7. Packages
export async function listHostPackages(
  nodeId: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<HostPackagesSnapshot>> {
  return apiClient.request<HostPackagesSnapshot>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/packages`,
    { method: 'GET', signal },
  );
}

export async function refreshHostAptIndex(
  nodeId: string,
  opts?: SysOpsMutationOptions,
): Promise<ApiEnvelope<HostPackagesOpResultDto>> {
  return apiClient.request<HostPackagesOpResultDto>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/packages/refresh`,
    {
      method: 'POST',
      signal: opts?.signal,
      stepUpToken: opts?.stepUpToken,
      approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
      stepUpAction: ACTION_HOST_PACKAGES_MUTATE,
      stepUpTargetId: nodeId,
      stepUpSummary: 'Refresh APT Package Index (apt update)',
    },
  );
}

export async function upgradeHostPackages(
  nodeId: string,
  req: UpgradeHostPackagesRequest,
  opts?: SysOpsMutationOptions,
): Promise<ApiEnvelope<HostPackagesOpResultDto>> {
  const body: UpgradeHostPackagesRequest = {
    mode: req.mode,
    packages: req.mode === APT_UPGRADE_MODE.SECURITY_ONLY ? [] : [...req.packages],
  };
  return apiClient.request<HostPackagesOpResultDto>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/packages/upgrade`,
    {
      method: 'POST',
      body: JSON.stringify(body),
      signal: opts?.signal,
      stepUpToken: opts?.stepUpToken,
      approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
      stepUpAction: ACTION_HOST_PACKAGES_MUTATE,
      stepUpTargetId: nodeId,
      stepUpSummary:
        body.mode === APT_UPGRADE_MODE.SECURITY_ONLY
          ? 'Upgrade Security OS Packages'
          : `Upgrade ${body.packages.length} OS Package(s)`,
    },
  );
}

// 8-10. Schedules
export async function listHostSchedules(
  nodeId: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<HostSchedulesSnapshot>> {
  return apiClient.request<HostSchedulesSnapshot>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/schedules`,
    { method: 'GET', signal },
  );
}

export async function upsertHostManagedCron(
  nodeId: string,
  slug: string,
  req: UpsertManagedCronRequest,
  opts?: SysOpsMutationOptions,
): Promise<ApiEnvelope<ManagedCronJobDto>> {
  const cleanSlug = slug.trim();
  const comment = req.comment?.trim();
  const body: Record<string, unknown> = {
    schedule: req.schedule.trim(),
    user: req.user.trim(),
    command: req.command,
    enabled: Boolean(req.enabled),
    ...(comment ? { comment } : {}),
  };
  return apiClient.request<ManagedCronJobDto>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/schedules/cron/${encodeURIComponent(cleanSlug)}`,
    {
      method: 'PUT',
      body: JSON.stringify(body),
      signal: opts?.signal,
      stepUpToken: opts?.stepUpToken,
      approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
      stepUpAction: ACTION_HOST_CRON_MUTATE,
      stepUpTargetId: nodeId,
      stepUpSummary: `Save Managed Cron (${cleanSlug})`,
    },
  );
}

export async function deleteHostManagedCron(
  nodeId: string,
  slug: string,
  opts?: SysOpsMutationOptions,
): Promise<ApiEnvelope<DeleteManagedCronResponse>> {
  const cleanSlug = slug.trim();
  return apiClient.request<DeleteManagedCronResponse>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/schedules/cron/${encodeURIComponent(cleanSlug)}`,
    {
      method: 'DELETE',
      signal: opts?.signal,
      stepUpToken: opts?.stepUpToken,
      approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
      stepUpAction: ACTION_HOST_CRON_MUTATE,
      stepUpTargetId: nodeId,
      stepUpSummary: `Delete Managed Cron (${cleanSlug})`,
    },
  );
}

// 11-17. Nginx & Revisions
export async function inspectHostNginx(
  nodeId: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<HostNginxSnapshot>> {
  return apiClient.request<HostNginxSnapshot>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/nginx`,
    { method: 'GET', signal },
  );
}

export async function readHostNginxVhost(
  nodeId: string,
  layout: NginxVhostLayout,
  name: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<HostNginxVhostContentDto>> {
  return apiClient.request<HostNginxVhostContentDto>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/nginx/vhosts/${encodeURIComponent(layout)}/${encodeURIComponent(name)}`,
    { method: 'GET', signal },
  );
}

export async function applyHostNginxVhost(
  nodeId: string,
  req: ApplyHostNginxVhostRequest,
  opts?: SysOpsMutationOptions,
): Promise<ApiEnvelope<NginxVhostApplyResponse>> {
  const expected = req.expected_sha256?.trim();
  const body: Record<string, unknown> = {
    name: req.name.trim(),
    content: req.content,
    enabled: Boolean(req.enabled),
    ...(req.layout ? { layout: req.layout } : {}),
    ...(expected ? { expected_sha256: expected } : {}),
  };
  return apiClient.request<NginxVhostApplyResponse>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/nginx/vhosts`,
    {
      method: 'PUT',
      body: JSON.stringify(body),
      signal: opts?.signal,
      stepUpToken: opts?.stepUpToken,
      approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
      stepUpAction: ACTION_HOST_NGINX_MUTATE,
      stepUpTargetId: nodeId,
      stepUpSummary: `Apply Nginx Vhost (${req.name.trim()})`,
    },
  );
}

export async function deleteHostNginxVhost(
  nodeId: string,
  layout: NginxVhostLayout,
  name: string,
  expectedSha256?: string | null,
  opts?: SysOpsMutationOptions,
): Promise<ApiEnvelope<NginxVhostDeleteResponse>> {
  const params = new URLSearchParams();
  const expected = expectedSha256?.trim();
  if (expected) params.set('expected_sha256', expected);
  const qs = params.toString();
  return apiClient.request<NginxVhostDeleteResponse>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/nginx/vhosts/${encodeURIComponent(layout)}/${encodeURIComponent(name)}${qs ? `?${qs}` : ''}`,
    {
      method: 'DELETE',
      signal: opts?.signal,
      stepUpToken: opts?.stepUpToken,
      approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
      stepUpAction: ACTION_HOST_NGINX_MUTATE,
      stepUpTargetId: nodeId,
      stepUpSummary: `Delete Nginx Vhost (${name})`,
    },
  );
}

export async function listHostNginxRevisions(
  nodeId: string,
  filter?: { vhost_name?: string; layout?: NginxVhostLayout; limit?: number },
  signal?: AbortSignal,
): Promise<ApiEnvelope<NginxRevisionSummaryDto[]>> {
  const params = new URLSearchParams();
  if (filter?.vhost_name?.trim()) params.set('vhost_name', filter.vhost_name.trim());
  if (filter?.layout) params.set('layout', filter.layout);
  if (filter?.limit !== undefined) {
    params.set('limit', String(Math.min(100, Math.max(1, Math.trunc(filter.limit)))));
  }
  const qs = params.toString();
  return apiClient.request<NginxRevisionSummaryDto[]>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/nginx/revisions${qs ? `?${qs}` : ''}`,
    { method: 'GET', signal },
  );
}

export async function getHostNginxRevision(
  nodeId: string,
  revisionId: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<NginxRevisionDetailDto>> {
  return apiClient.request<NginxRevisionDetailDto>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/nginx/revisions/${encodeURIComponent(revisionId)}`,
    { method: 'GET', signal },
  );
}

export async function rollbackHostNginxRevision(
  nodeId: string,
  revisionId: string,
  expectedSha256?: string | null,
  opts?: SysOpsMutationOptions,
): Promise<ApiEnvelope<NginxVhostApplyResponse>> {
  const expected = expectedSha256?.trim();
  const body = expected ? JSON.stringify({ expected_sha256: expected }) : undefined;
  return apiClient.request<NginxVhostApplyResponse>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/nginx/revisions/${encodeURIComponent(revisionId)}/rollback`,
    {
      method: 'POST',
      body,
      signal: opts?.signal,
      stepUpToken: opts?.stepUpToken,
      approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
      stepUpAction: ACTION_HOST_NGINX_MUTATE,
      stepUpTargetId: nodeId,
      stepUpSummary: `Rollback Nginx Revision (${revisionId.slice(0, 8)})`,
    },
  );
}

const RESERVED_LOCAL_TLDS = new Set([
  'localhost',
  'localdomain',
  'local',
  'internal',
  'arpa',
  'invalid',
  'test',
]);

export function validateRfcFqdnClient(raw: string): string | null {
  const val = raw.trim();
  if (
    !val ||
    val.length > 253 ||
    val.startsWith('-') ||
    val.endsWith('-') ||
    val.startsWith('.') ||
    val.endsWith('.') ||
    !val.includes('.') ||
    /[\s\x00-\x1f\x7f]/.test(val) ||
    IPV4_RE.test(val) ||
    val.includes(':')
  ) {
    return `Invalid public FQDN "${raw}".`;
  }
  const labels = val.split('.');
  for (const label of labels) {
    if (
      !label ||
      label.length > 63 ||
      !/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(label) ||
      label.toLowerCase().startsWith('xn--')
    ) {
      return `Invalid DNS label "${label}" in "${raw}".`;
    }
  }
  const tld = labels[labels.length - 1]?.toLowerCase() ?? '';
  if (tld.length < 2 || /^\d+$/.test(tld) || RESERVED_LOCAL_TLDS.has(tld)) {
    return `Invalid or reserved top-level domain ".${tld}" in "${raw}".`;
  }
  return null;
}

export function validateNginxServerNameClient(raw: string): string | null {
  const val = raw.trim();
  if (val.startsWith('*.')) {
    return validateRfcFqdnClient(val.slice(2));
  }
  return validateRfcFqdnClient(val);
}

export function validateNginxUpstreamUrlClient(raw: string): string | null {
  const val = raw.trim();
  if (!val) return 'Upstream URL is required.';
  if (/[\s;{}#'"\x00-\x1f\x7f]/.test(val)) {
    return 'Upstream URL contains forbidden characters.';
  }
  if (!/^https?:\/\/[^/\s]+/i.test(val)) {
    return 'Upstream URL must start with http:// or https://.';
  }
  try {
    const parsed = new URL(val);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return 'Upstream URL must use http:// or https://.';
    }
    if (!parsed.hostname) return 'Upstream URL requires a host.';
  } catch {
    return 'Upstream URL is not a valid URL.';
  }
  return null;
}

export function validateCertbotEmailClient(raw: string): string | null {
  const val = raw.trim();
  if (val.length < 3 || val.length > 254 || val.startsWith('-') || /[\s\x00-\x1f\x7f]/.test(val)) {
    return 'Enter a valid contact email address.';
  }
  const parts = val.split('@');
  if (parts.length !== 2) return 'Contact email must contain exactly one "@".';
  const [local, domain] = parts;
  if (
    !local ||
    local.length > 64 ||
    local.startsWith('.') ||
    local.startsWith('-') ||
    local.endsWith('.') ||
    local.includes('..') ||
    !/^[A-Za-z0-9._+-]+$/.test(local)
  ) {
    return 'Contact email local part contains invalid characters.';
  }
  return validateRfcFqdnClient(domain);
}

export function isCertbotDisabledError(err: unknown): boolean {
  if (!(err instanceof ApiError)) return false;
  if (err.status !== 403 && err.code !== 'FORBIDDEN') return false;
  const msg = err.message.toLowerCase();
  return msg.includes('agent_allow_certbot') || msg.includes('certbot');
}

export function buildNginxWizardApplyApprovalPayload(
  nodeId: string,
  spec: NginxReverseProxySpec,
  contentSha256: string,
): Record<string, unknown> {
  return {
    op: 'wizard_apply',
    node_id: nodeId,
    name: spec.vhost_filename.trim(),
    server_names: spec.server_names.map((s) => s.trim()).filter(Boolean),
    upstream_url: spec.upstream_url.trim(),
    enable_tls: Boolean(spec.enable_tls),
    content_sha256: contentSha256.trim(),
  };
}

export function buildNginxCertbotApprovalPayload(
  nodeId: string,
  req: IssueNginxTlsCertRequest,
): Record<string, unknown> {
  return {
    op: 'certbot_issue',
    node_id: nodeId,
    domain: req.domain.trim().toLowerCase(),
    email: req.email.trim(),
    staging: Boolean(req.staging),
  };
}

export function buildHostPackagesUpgradeStreamUrl(nodeId: string): string {
  return `/api/v1/hosts/${encodeURIComponent(nodeId)}/packages/upgrade/stream`;
}

export async function previewHostNginxWizard(
  nodeId: string,
  spec: NginxReverseProxySpec,
  signal?: AbortSignal,
): Promise<ApiEnvelope<NginxWizardPreviewResponse>> {
  const body: NginxReverseProxySpec = {
    vhost_filename: spec.vhost_filename.trim(),
    server_names: spec.server_names.map((s) => s.trim()).filter(Boolean),
    upstream_url: spec.upstream_url.trim(),
    enable_websocket: Boolean(spec.enable_websocket),
    client_max_body_size_mb: Math.trunc(spec.client_max_body_size_mb),
    force_https_redirect: Boolean(spec.enable_tls && spec.force_https_redirect),
    enable_tls: Boolean(spec.enable_tls),
    ...(spec.ssl_cert_path?.trim() ? { ssl_cert_path: spec.ssl_cert_path.trim() } : {}),
    ...(spec.ssl_key_path?.trim() ? { ssl_key_path: spec.ssl_key_path.trim() } : {}),
    extra_security_headers: Boolean(spec.extra_security_headers),
    ...(spec.rate_limit_rps !== undefined && spec.rate_limit_rps !== null
      ? { rate_limit_rps: Math.trunc(spec.rate_limit_rps) }
      : {}),
  };
  return apiClient.request<NginxWizardPreviewResponse>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/nginx/wizard/preview`,
    {
      method: 'POST',
      body: JSON.stringify(body),
      signal,
    },
  );
}

export async function applyHostNginxWizard(
  nodeId: string,
  req: NginxReverseProxySpec,
  opts?: SysOpsMutationOptions,
): Promise<ApiEnvelope<NginxVhostApplyResponse>> {
  const body: NginxReverseProxySpec = {
    vhost_filename: req.vhost_filename.trim(),
    server_names: req.server_names.map((s) => s.trim()).filter(Boolean),
    upstream_url: req.upstream_url.trim(),
    enable_websocket: Boolean(req.enable_websocket),
    client_max_body_size_mb: Math.trunc(req.client_max_body_size_mb),
    force_https_redirect: Boolean(req.enable_tls && req.force_https_redirect),
    enable_tls: Boolean(req.enable_tls),
    ...(req.ssl_cert_path?.trim() ? { ssl_cert_path: req.ssl_cert_path.trim() } : {}),
    ...(req.ssl_key_path?.trim() ? { ssl_key_path: req.ssl_key_path.trim() } : {}),
    extra_security_headers: Boolean(req.extra_security_headers),
    ...(req.rate_limit_rps !== undefined && req.rate_limit_rps !== null
      ? { rate_limit_rps: Math.trunc(req.rate_limit_rps) }
      : {}),
  };
  return apiClient.request<NginxVhostApplyResponse>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/nginx/wizard/apply`,
    {
      method: 'POST',
      body: JSON.stringify(body),
      signal: opts?.signal,
      stepUpToken: opts?.stepUpToken,
      approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
      stepUpAction: ACTION_HOST_NGINX_MUTATE,
      stepUpTargetId: nodeId,
      stepUpSummary: `Apply Nginx Proxy Wizard (${body.vhost_filename})`,
    },
  );
}

export async function issueHostNginxCertbot(
  nodeId: string,
  req: IssueNginxTlsCertRequest,
  opts?: SysOpsMutationOptions,
): Promise<ApiEnvelope<IssueNginxTlsCertResult>> {
  const domain = req.domain.trim().toLowerCase();
  const body: IssueNginxTlsCertRequest = {
    domain,
    email: req.email.trim(),
    staging: Boolean(req.staging),
  };
  return apiClient.request<IssueNginxTlsCertResult>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/nginx/certbot`,
    {
      method: 'POST',
      body: JSON.stringify(body),
      signal: opts?.signal,
      stepUpToken: opts?.stepUpToken,
      approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
      stepUpAction: ACTION_HOST_NGINX_MUTATE,
      stepUpTargetId: nodeId,
      stepUpSummary: `Issue TLS Certificate via Certbot (${domain})`,
    },
  );
}
