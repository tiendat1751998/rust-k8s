import { ACTION_HOST_SYSCTL_WRITE, type SysctlKeyValueInput } from '@/api/approvals';
import { apiClient, type ApiEnvelope } from '@/api/client';

export const DIAGNOSTICS_SUB_PANEL = {
  NET_PROBE: 'net-probe',
  KERNEL_JOURNAL: 'kernel-journal',
  SYSCTL: 'sysctl',
  SSH_POSTURE: 'ssh-posture',
} as const;

export type DiagnosticsSubPanelKind =
  (typeof DIAGNOSTICS_SUB_PANEL)[keyof typeof DIAGNOSTICS_SUB_PANEL];

export const NET_PROBE_KIND = {
  DNS: 'dns',
  TCP: 'tcp',
  HTTP: 'http',
  TLS: 'tls',
} as const;

export type NetProbeKind = (typeof NET_PROBE_KIND)[keyof typeof NET_PROBE_KIND];

export const NET_PROBE_HTTP_METHOD = {
  GET: 'GET',
  HEAD: 'HEAD',
} as const;

export type NetProbeHttpMethod =
  (typeof NET_PROBE_HTTP_METHOD)[keyof typeof NET_PROBE_HTTP_METHOD];

export const TCP_SOCKET_STATE = {
  ESTABLISHED: 'established',
  SYN_SENT: 'syn_sent',
  SYN_RECV: 'syn_recv',
  FIN_WAIT1: 'fin_wait1',
  FIN_WAIT2: 'fin_wait2',
  TIME_WAIT: 'time_wait',
  CLOSE: 'close',
  CLOSE_WAIT: 'close_wait',
  LAST_ACK: 'last_ack',
  LISTEN: 'listen',
  CLOSING: 'closing',
  UNKNOWN: 'unknown',
} as const;

export type TcpSocketState = (typeof TCP_SOCKET_STATE)[keyof typeof TCP_SOCKET_STATE];

export const TCP_SOCKET_STATE_LABELS: Readonly<Record<TcpSocketState, string>> = {
  [TCP_SOCKET_STATE.ESTABLISHED]: 'ESTABLISHED',
  [TCP_SOCKET_STATE.LISTEN]: 'LISTEN',
  [TCP_SOCKET_STATE.TIME_WAIT]: 'TIME_WAIT',
  [TCP_SOCKET_STATE.CLOSE_WAIT]: 'CLOSE_WAIT',
  [TCP_SOCKET_STATE.SYN_SENT]: 'SYN_SENT',
  [TCP_SOCKET_STATE.SYN_RECV]: 'SYN_RECV',
  [TCP_SOCKET_STATE.FIN_WAIT1]: 'FIN_WAIT1',
  [TCP_SOCKET_STATE.FIN_WAIT2]: 'FIN_WAIT2',
  [TCP_SOCKET_STATE.LAST_ACK]: 'LAST_ACK',
  [TCP_SOCKET_STATE.CLOSING]: 'CLOSING',
  [TCP_SOCKET_STATE.CLOSE]: 'CLOSE',
  [TCP_SOCKET_STATE.UNKNOWN]: 'UNKNOWN',
};

export const NET_PROBE_TIMEOUT_BOUNDS = {
  MIN_MS: 200,
  DEFAULT_MS: 3_000,
  MAX_MS: 10_000,
} as const;

export const KERNEL_JOURNAL_BOUNDS = {
  MIN_LINES: 1,
  DEFAULT_LINES: 200,
  MAX_LINES: 500,
  MIN_SINCE_SECS: 60,
  MAX_SINCE_SECS: 604_800,
  MAX_GREP_LEN: 256,
} as const;

export const DISK_USAGE_BOUNDS = {
  MIN_DEPTH: 1,
  DEFAULT_DEPTH: 2,
  MAX_DEPTH: 4,
  MIN_TOP_N: 1,
  DEFAULT_TOP_N: 30,
  MAX_TOP_N: 100,
} as const;

export const KERNEL_JOURNAL_PRIORITY_OPTIONS = [
  { value: '', label: 'All priorities (0-7)' },
  { value: '0', label: '0 — Emergency' },
  { value: '1', label: '1 — Alert' },
  { value: '2', label: '2 — Critical' },
  { value: '3', label: '3 — Error' },
  { value: '4', label: '4 — Warning' },
  { value: '5', label: '5 — Notice' },
  { value: '6', label: '6 — Info' },
  { value: '7', label: '7 — Debug' },
] as const;

export const KERNEL_JOURNAL_SINCE_OPTIONS = [
  { value: '', label: 'Any window' },
  { value: '300', label: 'Last 5 min' },
  { value: '900', label: 'Last 15 min' },
  { value: '3600', label: 'Last 1 hour' },
  { value: '21600', label: 'Last 6 hours' },
  { value: '86400', label: 'Last 24 hours' },
  { value: '604800', label: 'Last 7 days' },
] as const;

export const SYSCTL_PREFIX_OPTIONS = [
  { id: '', label: 'All' },
  { id: 'net.', label: 'net.*' },
  { id: 'vm.', label: 'vm.*' },
  { id: 'fs.', label: 'fs.*' },
  { id: 'kernel.', label: 'kernel.*' },
] as const;

const WRITABLE_SYSCTL_PREFIXES: readonly string[] = ['net.', 'vm.', 'fs.'];

/** Mirrors `crates/k8s-agent/src/diagnostics/sysctl.rs` security denylist. */
const DENIED_SYSCTL_KEYS: ReadonlySet<string> = new Set([
  'fs.suid_dumpable',
  'fs.protected_hardlinks',
  'fs.protected_symlinks',
  'fs.protected_fifos',
  'fs.protected_regular',
  'vm.mmap_min_addr',
  'vm.unprivileged_userfaultfd',
  'net.core.bpf_jit_harden',
  'net.core.bpf_jit_enable',
  'net.core.bpf_jit_kallsyms',
]);

export function isWritableSysctlKeyClient(key: string): boolean {
  const clean = key.trim();
  if (!clean || DENIED_SYSCTL_KEYS.has(clean)) return false;
  return WRITABLE_SYSCTL_PREFIXES.some((prefix) => clean.startsWith(prefix));
}

/**
 * Infers whether the host agent has `AGENT_ALLOW_SYSCTL_WRITE=true` from the inspected entries.
 * Agent marks `entry.writable = cfg.allow_sysctl_write && is_writable_sysctl_key(key)`.
 * When allowlisted keys exist in the snapshot and none are writable, agent writes are disabled.
 */
export function isHostSysctlWriteEnabled(entries: readonly SysctlEntry[]): boolean {
  let sawAllowlistedKey = false;
  for (const entry of entries) {
    if (entry.writable) return true;
    if (isWritableSysctlKeyClient(entry.key)) {
      sawAllowlistedKey = true;
    }
  }
  return !sawAllowlistedKey;
}

export interface NetProbeRequest {
  probe_kind: NetProbeKind;
  target: string;
  port?: number;
  http_method?: NetProbeHttpMethod;
  timeout_ms?: number;
  allow_private_targets?: boolean;
}

export interface NetProbeResult {
  probe_kind: NetProbeKind;
  target: string;
  ok: boolean;
  latency_ms: number;
  resolved_ips?: string[];
  http_status?: number | null;
  tls_subject?: string | null;
  tls_issuer?: string | null;
  tls_not_after?: string | null;
  tls_days_remaining?: number | null;
  tls_protocol?: string | null;
  body_snippet?: string | null;
  error?: string | null;
}

export interface RemotePeerCount {
  remote_ip: string;
  connection_count: number;
  established_count: number;
  time_wait_count: number;
}

export interface TcpSocketSummary {
  total_sockets: number;
  states: Partial<Record<TcpSocketState, number>>;
  top_remote_peers: RemotePeerCount[];
  truncated: boolean;
  collected_at: string;
}

export interface KernelJournalQuery {
  kernel_only?: boolean;
  unit?: string;
  max_priority?: number | null;
  lines?: number;
  since_secs?: number | null;
  grep?: string;
}

export interface KernelJournalEntry {
  timestamp?: string | null;
  priority?: number | null;
  unit?: string | null;
  message: string;
}

export interface KernelPriorityJournalResponse {
  kernel_only: boolean;
  max_priority: number | null;
  unit: string | null;
  lines: number;
  since_secs: number | null;
  grep: string | null;
  entry_count: number;
  truncated: boolean;
  entries: KernelJournalEntry[];
  output: string;
}

export interface SysctlQuery {
  prefix?: string;
  search?: string;
  limit?: number;
}

export interface SysctlEntry {
  key: string;
  value: string;
  managed: boolean;
  writable: boolean;
}

export interface InspectSysctlResponse {
  entries: SysctlEntry[];
  managed_file: string;
  truncated: boolean;
  collected_at: string;
}

export interface ApplySysctlDropInRequest {
  entries: SysctlKeyValueInput[];
  persist: boolean;
}

export interface ApplySysctlDropInResponse {
  applied: SysctlKeyValueInput[];
  drop_in_path: string;
  persisted: boolean;
  applied_at: string;
}

export interface LoginUserSummary {
  username: string;
  uid: number;
  gid: number;
  home_dir: string;
  shell: string;
  is_locked: boolean;
  has_sudo_group: boolean;
  authorized_keys_count: number;
}

export interface AuthorizedKeySummary {
  username: string;
  key_type: string;
  fingerprint_sha256: string;
  comment?: string | null;
  has_options: boolean;
}

export interface SudoNopasswdSummary {
  source_file: string;
  principal: string;
  rule_summary: string;
}

export interface HostSshPostureReport {
  sshd_installed: boolean;
  sshd_active: boolean;
  permit_root_login?: string | null;
  password_authentication?: boolean | null;
  pubkey_authentication?: boolean | null;
  ssh_port?: number | null;
  login_users: LoginUserSummary[];
  authorized_keys: AuthorizedKeySummary[];
  sudo_nopasswd: SudoNopasswdSummary[];
  warnings: string[];
  collected_at: string;
}

export interface DiskUsageQuery {
  path: string;
  max_depth?: number;
  top_n?: number;
  one_file_system?: boolean;
}

export interface DiskUsageNode {
  path: string;
  size_bytes: number;
  file_count: number;
  dir_count: number;
  is_dir: boolean;
  children?: DiskUsageNode[];
}

export interface DiskUsageResponse {
  root_path: string;
  total_bytes: number;
  visited_entries: number;
  truncated: boolean;
  truncated_reason?: string | null;
  root: DiskUsageNode;
  elapsed_ms: number;
  collected_at: string;
}

export async function runHostNetProbe(
  nodeId: string,
  payload: NetProbeRequest,
  signal?: AbortSignal,
): Promise<ApiEnvelope<NetProbeResult>> {
  const body: NetProbeRequest = {
    probe_kind: payload.probe_kind,
    target: payload.target.trim(),
    ...(payload.port !== undefined ? { port: payload.port } : {}),
    ...(payload.http_method !== undefined ? { http_method: payload.http_method } : {}),
    ...(payload.timeout_ms !== undefined ? { timeout_ms: payload.timeout_ms } : {}),
    ...(payload.allow_private_targets !== undefined
      ? { allow_private_targets: payload.allow_private_targets }
      : {}),
  };
  return apiClient.request<NetProbeResult>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/diagnostics/net-probe`,
    {
      method: 'POST',
      body: JSON.stringify(body),
      signal,
    },
  );
}

export async function inspectHostSockets(
  nodeId: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<TcpSocketSummary>> {
  return apiClient.request<TcpSocketSummary>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/diagnostics/sockets`,
    { method: 'GET', signal },
  );
}

export async function readHostKernelJournal(
  nodeId: string,
  query: KernelJournalQuery = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<KernelPriorityJournalResponse>> {
  const params = new URLSearchParams();
  if (query.kernel_only !== undefined) {
    params.set('kernel_only', String(query.kernel_only));
  }
  if (query.unit?.trim()) {
    params.set('unit', query.unit.trim());
  }
  if (query.max_priority !== undefined && query.max_priority !== null) {
    params.set('max_priority', String(query.max_priority));
  }
  if (query.lines !== undefined) {
    params.set('lines', String(query.lines));
  }
  if (query.since_secs !== undefined && query.since_secs !== null) {
    params.set('since_secs', String(query.since_secs));
  }
  if (query.grep?.trim()) {
    params.set('grep', query.grep.trim());
  }
  const qs = params.toString();
  return apiClient.request<KernelPriorityJournalResponse>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/diagnostics/kernel-journal${qs ? `?${qs}` : ''}`,
    { method: 'GET', signal },
  );
}

export async function inspectHostSysctl(
  nodeId: string,
  query: SysctlQuery = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<InspectSysctlResponse>> {
  const params = new URLSearchParams();
  if (query.prefix?.trim()) {
    params.set('prefix', query.prefix.trim());
  }
  if (query.search?.trim()) {
    params.set('search', query.search.trim());
  }
  if (query.limit !== undefined) {
    params.set('limit', String(query.limit));
  }
  const qs = params.toString();
  return apiClient.request<InspectSysctlResponse>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/diagnostics/sysctl${qs ? `?${qs}` : ''}`,
    { method: 'GET', signal },
  );
}

export async function applyHostSysctl(
  nodeId: string,
  payload: ApplySysctlDropInRequest,
  opts: {
    stepUpToken?: string;
    approvalRequestId?: string;
    signal?: AbortSignal;
  } = {},
): Promise<ApiEnvelope<ApplySysctlDropInResponse>> {
  return apiClient.request<ApplySysctlDropInResponse>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/diagnostics/sysctl`,
    {
      method: 'PUT',
      body: JSON.stringify(payload),
      stepUpToken: opts.stepUpToken,
      stepUpAction: ACTION_HOST_SYSCTL_WRITE,
      stepUpTargetId: nodeId,
      stepUpSummary: `Apply ${payload.entries.length} sysctl parameter(s) on host`,
      approvalRequestId: opts.approvalRequestId,
      signal: opts.signal,
    },
  );
}

export async function auditHostSshPosture(
  nodeId: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<HostSshPostureReport>> {
  return apiClient.request<HostSshPostureReport>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/diagnostics/ssh-posture`,
    { method: 'GET', signal },
  );
}

export async function analyzeHostDiskUsage(
  nodeId: string,
  query: DiskUsageQuery,
  signal?: AbortSignal,
): Promise<ApiEnvelope<DiskUsageResponse>> {
  const params = new URLSearchParams();
  params.set('path', query.path.trim() || '/');
  if (query.max_depth !== undefined) {
    params.set('max_depth', String(query.max_depth));
  }
  if (query.top_n !== undefined) {
    params.set('top_n', String(query.top_n));
  }
  if (query.one_file_system !== undefined) {
    params.set('one_file_system', String(query.one_file_system));
  }
  return apiClient.request<DiskUsageResponse>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/files/disk-usage?${params.toString()}`,
    { method: 'GET', signal },
  );
}
