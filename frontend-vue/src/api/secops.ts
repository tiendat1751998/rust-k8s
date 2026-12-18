import { apiClient, type ApiEnvelope } from '@/api/client';
import type { ClusterStatus } from '@/api/hosts';
import type { NodeStatus } from '@/api/telemetry';

const enc = encodeURIComponent;

export const ACTION_HOST_IP_BANLIST_MUTATE = 'host.secops.ip_banlist.mutate' as const;
export const HARDENING_CHAIN_IP_BANLIST = 'K8SAGENTS_IP_BANLIST' as const;

export const MIN_IP_BAN_TTL_SECS = 60;
export const MAX_IP_BAN_TTL_SECS = 2_592_000;
export const MAX_IP_BAN_REASON_LEN = 256;
export const MIN_INTRUSION_WINDOW_SECS = 300;
export const MAX_INTRUSION_WINDOW_SECS = 604_800;
export const DEFAULT_INTRUSION_WINDOW_SECS = 86_400;
export const DEFAULT_INTRUSION_MAX_OFFENDERS = 25;
export const MAX_INTRUSION_OFFENDERS = 100;

export const SECOPS_SEVERITY = {
  PASS: 'pass',
  INFO: 'info',
  WARNING: 'warning',
  CRITICAL: 'critical',
} as const;

export type SecOpsSeverity = (typeof SECOPS_SEVERITY)[keyof typeof SECOPS_SEVERITY];

export const SECOPS_CATEGORY = {
  LINUX_SSH: 'linux_ssh',
  LINUX_SYSCTL: 'linux_sysctl',
  FILE_INTEGRITY: 'file_integrity',
  FIREWALL_PERSISTENCE: 'firewall_persistence',
  OS_PATCHING: 'os_patching',
  DOCKER_RUNTIME: 'docker_runtime',
  KUBERNETES_PSS: 'kubernetes_pss',
  KUBERNETES_RBAC: 'kubernetes_rbac',
} as const;

export type SecOpsCategory = (typeof SECOPS_CATEGORY)[keyof typeof SECOPS_CATEGORY];

export const IP_BAN_ACTION = {
  BAN: 'ban',
  UNBAN: 'unban',
} as const;

export type IpBanAction = (typeof IP_BAN_ACTION)[keyof typeof IP_BAN_ACTION];

export interface SecOpsCheckFindingDto {
  check_id: string;
  category: SecOpsCategory;
  severity: SecOpsSeverity;
  title: string;
  detail: string;
  remediation_hint: string;
}

export interface HostSecOpsPostureSnapshot {
  score: number;
  grade: string;
  cis_checks: SecOpsCheckFindingDto[];
  fim_files_checked: number;
  wildcard_listeners_count: number;
  privileged_containers: string[];
  security_upgradable: number;
  reboot_required: boolean;
  hardening_persisted: boolean;
  active_ip_bans: number;
  scanned_at: string;
}

export interface SecOpsNodeSummaryDto {
  node_id: string;
  hostname: string;
  status: NodeStatus;
  score: number | null;
  grade: string | null;
  hardening_persisted: boolean | null;
  active_ip_bans: number | null;
  security_upgradable: number | null;
  reboot_required: boolean | null;
  privileged_containers: string[];
  cis_checks: SecOpsCheckFindingDto[];
}

export interface SecOpsK8sClusterFindingDto {
  cluster_id: string;
  cluster_name: string;
  status: ClusterStatus;
  privileged_pods_count: number;
  pods_missing_limits_count: number;
  dangerous_rbac_bindings_count: number;
  findings: SecOpsCheckFindingDto[];
}

export interface SecOpsOverviewDto {
  score: number;
  grade: string;
  nodes: SecOpsNodeSummaryDto[];
  k8s_findings: SecOpsK8sClusterFindingDto[];
  open_critical_incidents: number;
  drifted_baselines: number;
  expiring_certs: number;
  warnings: string[];
  scanned_at: string;
}

export interface IntrusionRadarQuery {
  window_secs?: number;
  max_offenders?: number;
}

export interface AuthIntrusionOffenderDto {
  source_ip: string;
  failed_count: number;
  targeted_users_redacted: string[];
  last_seen?: string | null;
  currently_banned: boolean;
}

export interface HostIpBanEntryDto {
  ip: string;
  reason?: string | null;
  created_at: string;
  expires_at?: string | null;
}

export interface AuthIntrusionRadarSnapshot {
  failed_attempts_total: number;
  accepted_logins_total: number;
  offenders: AuthIntrusionOffenderDto[];
  active_bans: HostIpBanEntryDto[];
  sources_scanned: string[];
  truncated: boolean;
}

export interface MutateHostIpBanlistHttpRequest {
  action: IpBanAction;
  ip: string;
  ttl_secs?: number | null;
  reason?: string | null;
}

export interface MutateHostIpBanlistResult {
  action: IpBanAction;
  ip: string;
  chain_synced: boolean;
  persisted: boolean;
  active_bans: HostIpBanEntryDto[];
}

export interface HostIpBanlistApprovalInput {
  node_id: string;
  action: IpBanAction;
  ip: string;
  ttl_secs?: number | null;
  reason?: string | null;
}

export interface SecOpsMutationOptions {
  stepUpToken?: string;
  approvalRequestId?: string;
  signal?: AbortSignal;
}

export const IP_BAN_TTL_PRESETS: readonly { label: string; secs: number }[] = [
  { label: '1h', secs: 3_600 },
  { label: '24h', secs: 86_400 },
  { label: '7d', secs: 604_800 },
];

export const INTRUSION_WINDOW_OPTIONS: readonly { label: string; secs: number }[] = [
  { label: '1h', secs: 3_600 },
  { label: '6h', secs: 21_600 },
  { label: '24h', secs: 86_400 },
  { label: '7d', secs: 604_800 },
];

const IPV4_RE =
  /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
const IPV6_CHARS_RE = /^[0-9a-fA-F:]+$/;
const IPV6_HEXTET_RE = /^[0-9a-fA-F]{1,4}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const IP_BAN_ACTION_SET: ReadonlySet<string> = new Set(Object.values(IP_BAN_ACTION));

function parseIpv6Segments(raw: string): number[] | null {
  if (!raw || raw.length > 45 || !raw.includes(':') || raw.includes(':::')) {
    return null;
  }

  let hexOnly = raw;
  if (raw.includes('.')) {
    const lastColon = raw.lastIndexOf(':');
    if (lastColon < 0) return null;
    const prefix = raw.slice(0, lastColon + 1);
    const v4Part = raw.slice(lastColon + 1);
    if (prefix.includes('.') || !IPV4_RE.test(v4Part)) return null;
    const [o0 = 0, o1 = 0, o2 = 0, o3 = 0] = v4Part.split('.').map((o) => Number.parseInt(o, 10));
    const hi = ((o0 << 8) | o1).toString(16);
    const lo = ((o2 << 8) | o3).toString(16);
    hexOnly = `${prefix}${hi}:${lo}`;
  }

  if (!IPV6_CHARS_RE.test(hexOnly) || hexOnly.includes(':::')) return null;

  const halves = hexOnly.split('::');
  if (halves.length > 2) return null;

  const leftHalf = halves[0] ?? '';
  const rightHalf = halves[1] ?? '';
  const leftGroups = leftHalf === '' ? [] : leftHalf.split(':');
  const rightGroups = halves.length === 2 && rightHalf !== '' ? rightHalf.split(':') : [];
  if (
    leftGroups.some((g) => !IPV6_HEXTET_RE.test(g)) ||
    rightGroups.some((g) => !IPV6_HEXTET_RE.test(g))
  ) {
    return null;
  }

  if (halves.length === 1) {
    if (leftGroups.length !== 8) return null;
    return leftGroups.map((g) => Number.parseInt(g, 16));
  }

  const missing = 8 - leftGroups.length - rightGroups.length;
  if (missing < 1) return null;

  const segments: number[] = [];
  for (const g of leftGroups) segments.push(Number.parseInt(g, 16));
  for (let i = 0; i < missing; i += 1) segments.push(0);
  for (const g of rightGroups) segments.push(Number.parseInt(g, 16));
  return segments;
}

function formatRfc5952Ipv6OrMappedV4(segments: readonly number[]): string {
  // Match Rust `common::normalize_ip_addr`: IPv4-mapped IPv6 (`::ffff:a.b.c.d`) -> canonical IPv4.
  if (
    segments[0] === 0 &&
    segments[1] === 0 &&
    segments[2] === 0 &&
    segments[3] === 0 &&
    segments[4] === 0 &&
    segments[5] === 0xffff
  ) {
    const s6 = segments[6] ?? 0;
    const s7 = segments[7] ?? 0;
    return `${s6 >> 8}.${s6 & 0xff}.${s7 >> 8}.${s7 & 0xff}`;
  }

  // RFC 5952 §4.2: compress the leftmost longest run of >= 2 contiguous zero hextets.
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i += 1) {
    if (segments[i] === 0) {
      if (curStart === -1) curStart = i;
      curLen += 1;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }

  if (bestLen < 2) {
    return segments.map((s) => s.toString(16)).join(':');
  }
  const left = segments.slice(0, bestStart).map((s) => s.toString(16)).join(':');
  const right = segments.slice(bestStart + bestLen).map((s) => s.toString(16)).join(':');
  return `${left}::${right}`;
}

/**
 * Normalizes IPv4, IPv4-mapped IPv6 (`::ffff:a.b.c.d` -> IPv4), and RFC 5952 IPv6
 * matching Rust `common::normalize_ip_addr(ip).to_string()`.
 */
export function normalizeIpAddrClient(raw: string): string {
  const trimmed = raw.trim();
  if (IPV4_RE.test(trimmed)) {
    return trimmed;
  }
  const segments = parseIpv6Segments(trimmed);
  if (segments) {
    return formatRfc5952Ipv6OrMappedV4(segments);
  }
  return trimmed;
}

export function validateBanlistIpClient(raw: string): string | null {
  const normalized = normalizeIpAddrClient(raw);
  if (!normalized || normalized.length > 64 || /[\s\x00-\x1f\x7f]/.test(normalized)) {
    return 'Enter a valid IPv4 or IPv6 address.';
  }
  if (!IPV4_RE.test(normalized) && parseIpv6Segments(normalized) === null) {
    return `Invalid IP address "${raw.trim()}".`;
  }
  return null;
}

export function secOpsCategoryLabel(category: SecOpsCategory): string {
  switch (category) {
    case SECOPS_CATEGORY.LINUX_SSH:
      return 'Linux SSH';
    case SECOPS_CATEGORY.LINUX_SYSCTL:
      return 'Linux Sysctl';
    case SECOPS_CATEGORY.FILE_INTEGRITY:
      return 'File Integrity';
    case SECOPS_CATEGORY.FIREWALL_PERSISTENCE:
      return 'Firewall Persistence';
    case SECOPS_CATEGORY.OS_PATCHING:
      return 'OS Patching';
    case SECOPS_CATEGORY.DOCKER_RUNTIME:
      return 'Docker Runtime';
    case SECOPS_CATEGORY.KUBERNETES_PSS:
      return 'K8s PSS';
    case SECOPS_CATEGORY.KUBERNETES_RBAC:
      return 'K8s RBAC';
    default:
      return category;
  }
}

export function secOpsSeverityBadgeClass(severity: SecOpsSeverity): string {
  switch (severity) {
    case SECOPS_SEVERITY.CRITICAL:
      return 'badge-rose';
    case SECOPS_SEVERITY.WARNING:
      return 'badge-amber';
    case SECOPS_SEVERITY.PASS:
      return 'badge-emerald';
    default:
      return 'badge-sky';
  }
}

export function secOpsGradeBadgeClass(grade: string | null | undefined): string {
  switch ((grade ?? '').trim().toUpperCase()) {
    case 'A':
      return 'badge-emerald';
    case 'B':
      return 'badge-sky';
    case 'C':
      return 'badge-amber';
    case 'D':
    case 'F':
      return 'badge-rose';
    default:
      return 'badge-neutral';
  }
}

/**
 * Canonical `host.secops.ip_banlist.mutate` 4-Eyes payload (`v22_host_secops_ip_banlist_mutate`).
 * Byte-for-byte parity with `crates/control-plane/src/approvals/stage12_payloads.rs::build_host_ip_banlist_approval_payload`.
 */
export function buildHostIpBanlistApprovalPayload(
  input: HostIpBanlistApprovalInput,
): Record<string, unknown> {
  const nodeId = input.node_id.trim().toLowerCase();
  if (!UUID_RE.test(nodeId)) {
    throw new Error('node_id must be a valid canonical UUID');
  }
  if (!IP_BAN_ACTION_SET.has(input.action)) {
    throw new Error(`Invalid IP ban action '${String(input.action)}'`);
  }
  const ipErr = validateBanlistIpClient(input.ip);
  if (ipErr) {
    throw new Error(ipErr);
  }
  const normalizedIp = normalizeIpAddrClient(input.ip);

  let ttlSecs: number | null = null;
  if (input.ttl_secs !== null && input.ttl_secs !== undefined) {
    const truncated = Math.trunc(input.ttl_secs);
    if (
      !Number.isFinite(input.ttl_secs) ||
      truncated < MIN_IP_BAN_TTL_SECS ||
      truncated > MAX_IP_BAN_TTL_SECS
    ) {
      throw new Error(`ttl_secs must be within ${MIN_IP_BAN_TTL_SECS}..=${MAX_IP_BAN_TTL_SECS}`);
    }
    ttlSecs = truncated;
  }

  const cleanReason = input.reason?.trim() || null;
  if (cleanReason && cleanReason.length > MAX_IP_BAN_REASON_LEN) {
    throw new Error(`reason must be <= ${MAX_IP_BAN_REASON_LEN} characters`);
  }

  return {
    action: input.action,
    ip: normalizedIp,
    node_id: nodeId,
    reason: cleanReason,
    ttl_secs: ttlSecs,
  };
}

export function getSecOpsOverview(signal?: AbortSignal): Promise<ApiEnvelope<SecOpsOverviewDto>> {
  return apiClient.request<SecOpsOverviewDto>('/api/v1/secops/overview', {
    method: 'GET',
    signal,
  });
}

export function getHostSecOpsPosture(
  nodeId: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<HostSecOpsPostureSnapshot>> {
  return apiClient.request<HostSecOpsPostureSnapshot>(
    `/api/v1/hosts/${enc(nodeId.trim())}/secops/posture`,
    { method: 'GET', signal },
  );
}

export function getHostIntrusionRadar(
  nodeId: string,
  params: IntrusionRadarQuery = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<AuthIntrusionRadarSnapshot>> {
  const qs = new URLSearchParams();
  if (typeof params.window_secs === 'number' && Number.isFinite(params.window_secs)) {
    const clamped = Math.min(
      MAX_INTRUSION_WINDOW_SECS,
      Math.max(MIN_INTRUSION_WINDOW_SECS, Math.trunc(params.window_secs)),
    );
    qs.set('window_secs', String(clamped));
  }
  if (typeof params.max_offenders === 'number' && Number.isFinite(params.max_offenders)) {
    const clamped = Math.min(
      MAX_INTRUSION_OFFENDERS,
      Math.max(1, Math.trunc(params.max_offenders)),
    );
    qs.set('max_offenders', String(clamped));
  }
  const q = qs.toString();
  return apiClient.request<AuthIntrusionRadarSnapshot>(
    `/api/v1/hosts/${enc(nodeId.trim())}/secops/intrusion-radar${q ? `?${q}` : ''}`,
    { method: 'GET', signal },
  );
}

export function mutateHostIpBanlist(
  nodeId: string,
  body: MutateHostIpBanlistHttpRequest,
  opts?: SecOpsMutationOptions,
): Promise<ApiEnvelope<MutateHostIpBanlistResult>> {
  const cleanNodeId = nodeId.trim();
  const cleanIp = normalizeIpAddrClient(body.ip);
  const cleanReason = body.reason?.trim() || undefined;
  const wireBody: MutateHostIpBanlistHttpRequest = {
    action: body.action,
    ip: cleanIp,
    ...(body.ttl_secs !== undefined && body.ttl_secs !== null
      ? { ttl_secs: Math.trunc(body.ttl_secs) }
      : {}),
    ...(cleanReason ? { reason: cleanReason } : {}),
  };
  const verb = body.action === IP_BAN_ACTION.BAN ? 'Quarantine IP' : 'Unban IP';
  return apiClient.request<MutateHostIpBanlistResult>(
    `/api/v1/hosts/${enc(cleanNodeId)}/secops/ip-banlist`,
    {
      method: 'POST',
      body: JSON.stringify(wireBody),
      signal: opts?.signal,
      stepUpToken: opts?.stepUpToken,
      approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
      stepUpAction: ACTION_HOST_IP_BANLIST_MUTATE,
      stepUpTargetId: cleanNodeId,
      stepUpSummary: `${verb} ${cleanIp} (${cleanNodeId.slice(0, 8)})`,
    },
  );
}
