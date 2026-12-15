import {
  ACTION_HOST_K8S_ETCD_RECOVER,
  buildApprovalHelper,
  buildK8sEtcdRecoverApprovalPayload,
  type ApprovalHelperBundle,
} from '@/api/approvals';
import { ApiError, apiClient, type ApiEnvelope } from '@/api/client';

export const AGENT_ALLOWED_K8S_REMEDIATIONS = 'AGENT_ALLOWED_K8S_REMEDIATIONS';
export const AGENT_ALLOWED_SYSTEMD_UNITS = 'AGENT_ALLOWED_SYSTEMD_UNITS';

export const K8S_RESCUE_DEFAULT_JOURNAL_LINES = 50;
export const K8S_RESCUE_MAX_JOURNAL_LINES = 50;
export const JOURNAL_MIN_LINES = 1;
export const JOURNAL_MAX_LINES = 200;
export const MAX_SYSTEMD_UNIT_LEN = 128;

export const JOURNAL_LINE_PRESETS = [50, 100, 200] as const;

export const DEFAULT_SYSTEMD_UNITS = [
  'kubelet.service',
  'containerd.service',
  'etcd.service',
  'docker.service',
] as const;

export const K8S_RESCUE_SYSTEMD_STOP_UNITS = [
  'kubelet.service',
  'containerd.service',
  'etcd.service',
] as const;

export const K8S_REMEDIATION_KIND = {
  RESTART_KUBELET: 'restart_kubelet',
  RESTART_CONTAINERD: 'restart_containerd',
  RESTART_ETCD: 'restart_etcd',
  DISABLE_SWAP: 'disable_swap',
  PRUNE_DEAD_CONTAINERS: 'prune_dead_containers',
  RENEW_KUBEADM_CERTS: 'renew_kubeadm_certs',
  REPAIR_ETCD_DATA_DIR: 'repair_etcd_data_dir',
} as const;

export type K8sRemediationKind =
  (typeof K8S_REMEDIATION_KIND)[keyof typeof K8S_REMEDIATION_KIND];

export type K8sRemediationAction =
  | { kind: typeof K8S_REMEDIATION_KIND.RESTART_KUBELET }
  | { kind: typeof K8S_REMEDIATION_KIND.RESTART_CONTAINERD }
  | { kind: typeof K8S_REMEDIATION_KIND.RESTART_ETCD }
  | { kind: typeof K8S_REMEDIATION_KIND.DISABLE_SWAP }
  | {
      kind: typeof K8S_REMEDIATION_KIND.PRUNE_DEAD_CONTAINERS;
      include_unused_images: boolean;
    }
  | {
      kind: typeof K8S_REMEDIATION_KIND.RENEW_KUBEADM_CERTS;
      dry_run: boolean;
    }
  | {
      kind: typeof K8S_REMEDIATION_KIND.REPAIR_ETCD_DATA_DIR;
      allow_clean_rebootstrap_on_unrecoverable: boolean;
    };

export const K8S_CERT_STATUS = {
  OK: 'ok',
  EXPIRING_SOON: 'expiring_soon',
  CRITICAL: 'critical',
  EXPIRED: 'expired',
  INVALID: 'invalid',
} as const;

export type K8sCertHealthStatus =
  (typeof K8S_CERT_STATUS)[keyof typeof K8S_CERT_STATUS];

export const K8S_FINDING_SEVERITY = {
  INFO: 'info',
  WARNING: 'warning',
  CRITICAL: 'critical',
} as const;

export type K8sFindingSeverity =
  (typeof K8S_FINDING_SEVERITY)[keyof typeof K8S_FINDING_SEVERITY];

export const K8S_FINDING_CODE = {
  KUBELET_INACTIVE: 'kubelet_inactive',
  CONTAINERD_INACTIVE: 'containerd_inactive',
  ETCD_INACTIVE: 'etcd_inactive',
  SERVICE_MISSING: 'service_missing',
  PORT_NOT_LISTENING: 'port_not_listening',
  SWAP_ACTIVE: 'swap_active',
  DISK_PRESSURE: 'disk_pressure',
  CRICTL_UNAVAILABLE: 'crictl_unavailable',
  CONTROL_PLANE_POD_UNHEALTHY: 'control_plane_pod_unhealthy',
  ETCD_BBOLT_CORRUPTION: 'etcd_bbolt_corruption',
  PKI_DIR_MISSING: 'pki_dir_missing',
  PKI_CERT_EXPIRING_SOON: 'pki_cert_expiring_soon',
  PKI_CERT_CRITICAL: 'pki_cert_critical',
  PKI_CERT_EXPIRED: 'pki_cert_expired',
  PKI_CERT_INVALID: 'pki_cert_invalid',
  JOURNAL_READ_FAILED: 'journal_read_failed',
  NODE_HEALTHY: 'node_healthy',
} as const;

export type K8sFindingCode =
  (typeof K8S_FINDING_CODE)[keyof typeof K8S_FINDING_CODE];

export const SYSTEMD_ACTION = {
  START: 'start',
  STOP: 'stop',
  RESTART: 'restart',
  STATUS: 'status',
} as const;

export type SystemdAction =
  (typeof SYSTEMD_ACTION)[keyof typeof SYSTEMD_ACTION];

export const PLAYBOOK_SYSTEMD_ACTIONS = [
  SYSTEMD_ACTION.RESTART,
  SYSTEMD_ACTION.START,
  SYSTEMD_ACTION.STATUS,
] as const;

export type PlaybookSystemdAction = (typeof PLAYBOOK_SYSTEMD_ACTIONS)[number];

export const STEP_UP_ACTION = {
  K8S_RESCUE: 'host.k8s_rescue',
  K8S_ETCD_RECOVER: ACTION_HOST_K8S_ETCD_RECOVER,
  SYSTEMD_OP: 'host.systemd_op',
} as const;

export const FOUR_EYES_ACTION = {
  K8S_RESCUE_REMEDIATE: 'host.k8s_rescue',
  K8S_ETCD_RECOVER: ACTION_HOST_K8S_ETCD_RECOVER,
  HOST_SYSTEMD_STOP: 'host.systemd_stop',
} as const;

export const RESCUE_MODAL_TARGET = {
  K8S: 'k8s',
  SYSTEMD: 'systemd',
} as const;

export type RescueModalTarget =
  | {
      kind: typeof RESCUE_MODAL_TARGET.K8S;
      action: K8sRemediationAction;
      label: string;
      description: string;
      requiresFourEyes: boolean;
    }
  | {
      kind: typeof RESCUE_MODAL_TARGET.SYSTEMD;
      unit: string;
      action: SystemdAction;
      label: string;
      description: string;
      requiresFourEyes: boolean;
    };

export interface K8sServiceStatus {
  unit: string;
  active_state: string;
  sub_state: string;
  installed: boolean;
  detail?: string | null;
}

export interface K8sPortProbe {
  port: number;
  label: string;
  listening: boolean;
  error?: string | null;
}

export interface K8sSwapEntry {
  filename: string;
  swap_type: string;
  size_bytes: number;
  used_bytes: number;
  priority: number;
}

export interface K8sDiskCheck {
  path: string;
  total_bytes: number;
  available_bytes: number;
  used_pct: number;
  pressure: boolean;
}

export interface K8sCriContainerSummary {
  id: string;
  name: string;
  namespace: string;
  state: string;
  is_control_plane: boolean;
  created_at?: string | null;
}

export interface K8sPkiCertStatus {
  file_name: string;
  subject: string;
  not_after?: string | null;
  days_remaining?: number | null;
  status: K8sCertHealthStatus | string;
}

export interface K8sJournalTail {
  unit: string;
  lines: string[];
}

export interface K8sDiagnosticFinding {
  code: K8sFindingCode | string;
  severity: K8sFindingSeverity | string;
  summary: string;
  detail?: string | null;
  suggested_action?: K8sRemediationAction | null;
}

export interface StaticPodDiagnostic {
  name: string;
  manifest_present: boolean;
  status: string;
  last_error?: string | null;
}

export interface K8sNodeHealthSnapshot {
  checked_at: string;
  services: K8sServiceStatus[];
  ports: K8sPortProbe[];
  swap_active: boolean;
  swap_entries: K8sSwapEntry[];
  disk_checks: K8sDiskCheck[];
  static_pods: K8sCriContainerSummary[];
  static_pod_diagnostics?: StaticPodDiagnostic[];
  etcd_corruption_detail?: string | null;
  crictl_available: boolean;
  crictl_error?: string | null;
  pki_certs: K8sPkiCertStatus[];
  pki_dir_present: boolean;
  journal_tails: K8sJournalTail[];
  findings: K8sDiagnosticFinding[];
}

export interface K8sNodeRemediationResult {
  action: K8sRemediationAction;
  succeeded: boolean;
  dry_run: boolean;
  summary: string;
  output: string;
  duration_ms: number;
  executed_at: string;
}

export interface HostJournalResponse {
  node_id: string;
  hostname: string;
  unit: string;
  requested_lines: number;
  lines: string[];
  output: string;
  detail: Record<string, unknown> | null;
}

export interface HostSystemdOpRequest {
  unit: string;
  action: SystemdAction;
}

export interface HostSystemdOpResponse {
  node_id: string;
  hostname: string;
  unit: string;
  action: SystemdAction | string;
  output: string;
  detail: Record<string, unknown> | null;
}

const SYSTEMD_UNIT_SUFFIXES = [
  '.service',
  '.socket',
  '.timer',
  '.mount',
  '.automount',
  '.path',
  '.target',
  '.slice',
  '.scope',
  '.swap',
  '.device',
] as const;

const PERMANENT_SYSTEMD_DENYLIST = new Set([
  'k8s-agent',
  'sshd',
  'ssh',
  'openssh',
  'openssh-server',
  'dbus',
  'reboot',
  'poweroff',
  'shutdown',
  'halt',
]);

const VALIDATED_UNIT_CHAR_RE = /^[A-Za-z0-9@._-]+$/;

export function stripSystemdType(raw: string): string | null {
  const lower = raw.trim().toLowerCase();
  if (!lower || lower.includes('/') || lower.includes('\\') || lower.includes('..')) {
    return null;
  }
  const suffix = SYSTEMD_UNIT_SUFFIXES.find((s) => lower.endsWith(s));
  const withoutType = (suffix ? lower.slice(0, lower.length - suffix.length) : lower).trim();
  return withoutType.length > 0 ? withoutType : null;
}

export function normalizeSystemdUnitStem(raw: string): string | null {
  const withoutType = stripSystemdType(raw);
  if (!withoutType) return null;
  const stem = withoutType.split('@')[0]?.trim() ?? '';
  return stem.length > 0 ? stem : null;
}

export function isPermanentlyDeniedSystemdUnit(rawUnit: string): boolean {
  const stem = normalizeSystemdUnitStem(rawUnit);
  if (!stem) return true;
  return (
    PERMANENT_SYSTEMD_DENYLIST.has(stem) ||
    stem.startsWith('systemd-') ||
    stem.startsWith('openssh')
  );
}

export function isValidSystemdUnitSyntax(rawUnit: string): boolean {
  const trimmed = rawUnit.trim();
  return (
    trimmed.length >= 1 &&
    trimmed.length <= MAX_SYSTEMD_UNIT_LEN &&
    trimmed !== '.' &&
    !trimmed.startsWith('-') &&
    !trimmed.includes('..') &&
    VALIDATED_UNIT_CHAR_RE.test(trimmed)
  );
}

export function validateSystemdUnitName(rawUnit: string): string | null {
  const trimmed = rawUnit.trim();
  if (!trimmed) {
    return 'Systemd unit name is required.';
  }
  if (!isValidSystemdUnitSyntax(trimmed)) {
    return 'Invalid systemd unit name (1..=128 chars from [A-Za-z0-9@._-], no leading "-", ".", or "..").';
  }
  if (isPermanentlyDeniedSystemdUnit(trimmed)) {
    return 'Systemd unit is permanently denied on the security denylist (k8s-agent, ssh/sshd/openssh*, dbus, power units, systemd-*).';
  }
  return null;
}

export function validatePlaybookSystemdAction(rawAction: string): string | null {
  const trimmed = rawAction.trim().toLowerCase();
  if (
    trimmed === SYSTEMD_ACTION.RESTART ||
    trimmed === SYSTEMD_ACTION.START ||
    trimmed === SYSTEMD_ACTION.STATUS
  ) {
    return null;
  }
  return 'Playbook systemd_op allows only restart, start, or status (stop requires interactive 4-Eyes rescue).';
}

export function normalizeK8sRemediationAction(
  action: K8sRemediationAction,
): K8sRemediationAction {
  switch (action.kind) {
    case K8S_REMEDIATION_KIND.PRUNE_DEAD_CONTAINERS:
      return {
        kind: K8S_REMEDIATION_KIND.PRUNE_DEAD_CONTAINERS,
        include_unused_images: Boolean(action.include_unused_images),
      };
    case K8S_REMEDIATION_KIND.RENEW_KUBEADM_CERTS:
      return {
        kind: K8S_REMEDIATION_KIND.RENEW_KUBEADM_CERTS,
        dry_run: Boolean(action.dry_run),
      };
    case K8S_REMEDIATION_KIND.REPAIR_ETCD_DATA_DIR:
      return {
        kind: K8S_REMEDIATION_KIND.REPAIR_ETCD_DATA_DIR,
        allow_clean_rebootstrap_on_unrecoverable: Boolean(
          action.allow_clean_rebootstrap_on_unrecoverable,
        ),
      };
    case K8S_REMEDIATION_KIND.RESTART_KUBELET:
    case K8S_REMEDIATION_KIND.RESTART_CONTAINERD:
    case K8S_REMEDIATION_KIND.RESTART_ETCD:
    case K8S_REMEDIATION_KIND.DISABLE_SWAP:
      return { kind: action.kind };
  }
}

export function doesK8sRemediationRequireFourEyes(
  action: K8sRemediationAction,
): boolean {
  switch (action.kind) {
    case K8S_REMEDIATION_KIND.RESTART_ETCD:
    case K8S_REMEDIATION_KIND.PRUNE_DEAD_CONTAINERS:
    case K8S_REMEDIATION_KIND.REPAIR_ETCD_DATA_DIR:
      return true;
    case K8S_REMEDIATION_KIND.RENEW_KUBEADM_CERTS:
      return !action.dry_run;
    case K8S_REMEDIATION_KIND.RESTART_KUBELET:
    case K8S_REMEDIATION_KIND.RESTART_CONTAINERD:
    case K8S_REMEDIATION_KIND.DISABLE_SWAP:
      return false;
  }
}

export function k8sRemediationAllowlistName(action: K8sRemediationAction): string {
  return action.kind;
}

export function formatK8sRemediationLabel(action: K8sRemediationAction): string {
  switch (action.kind) {
    case K8S_REMEDIATION_KIND.RESTART_KUBELET:
      return 'Restart kubelet';
    case K8S_REMEDIATION_KIND.RESTART_CONTAINERD:
      return 'Restart containerd';
    case K8S_REMEDIATION_KIND.RESTART_ETCD:
      return 'Restart etcd';
    case K8S_REMEDIATION_KIND.DISABLE_SWAP:
      return 'Disable Swap (swapoff -a)';
    case K8S_REMEDIATION_KIND.PRUNE_DEAD_CONTAINERS:
      return action.include_unused_images
        ? 'Prune Dead Containers + Unused Images'
        : 'Prune Dead Containers (crictl)';
    case K8S_REMEDIATION_KIND.RENEW_KUBEADM_CERTS:
      return action.dry_run
        ? 'Check Cert Expiration (Dry-Run)'
        : 'Renew Kubeadm Certs (All)';
    case K8S_REMEDIATION_KIND.REPAIR_ETCD_DATA_DIR:
      return action.allow_clean_rebootstrap_on_unrecoverable
        ? 'Repair Etcd Control-Plane (with Clean Re-Bootstrap Fallback)'
        : 'Repair Etcd Control-Plane (Safe Snapshot Restore)';
  }
}

export function formatK8sRemediationCommandPreview(
  action: K8sRemediationAction,
): string {
  switch (action.kind) {
    case K8S_REMEDIATION_KIND.RESTART_KUBELET:
      return 'systemctl restart kubelet.service';
    case K8S_REMEDIATION_KIND.RESTART_CONTAINERD:
      return 'systemctl restart containerd.service';
    case K8S_REMEDIATION_KIND.RESTART_ETCD:
      return 'systemctl restart etcd.service';
    case K8S_REMEDIATION_KIND.DISABLE_SWAP:
      return 'swapoff -a';
    case K8S_REMEDIATION_KIND.PRUNE_DEAD_CONTAINERS:
      return action.include_unused_images
        ? 'crictl rm <exited-pods> && crictl rmi --prune'
        : 'crictl rm <exited-pods>';
    case K8S_REMEDIATION_KIND.RENEW_KUBEADM_CERTS:
      return action.dry_run
        ? 'kubeadm certs check-expiration'
        : 'kubeadm certs renew all';
    case K8S_REMEDIATION_KIND.REPAIR_ETCD_DATA_DIR:
      return action.allow_clean_rebootstrap_on_unrecoverable
        ? 'etcd 2-tier recovery: quarantine corrupt bbolt -> snapshot restore or PKI-preserving clean re-bootstrap'
        : 'etcd tier-1 recovery: quarantine corrupt bbolt -> restore latest verified snapshot';
  }
}

export function formatRescueModalCommandPreview(target: RescueModalTarget): string {
  if (target.kind === RESCUE_MODAL_TARGET.K8S) {
    return formatK8sRemediationCommandPreview(target.action);
  }
  return `systemctl ${target.action} ${target.unit.trim()}`;
}

export function resolveK8sRescueActionKind(action: K8sRemediationAction): string {
  return action.kind === K8S_REMEDIATION_KIND.REPAIR_ETCD_DATA_DIR
    ? FOUR_EYES_ACTION.K8S_ETCD_RECOVER
    : FOUR_EYES_ACTION.K8S_RESCUE_REMEDIATE;
}

export function buildK8sRescueApprovalPayload(
  nodeId: string,
  action: K8sRemediationAction,
): Record<string, unknown> {
  const normalized = normalizeK8sRemediationAction(action);
  if (normalized.kind === K8S_REMEDIATION_KIND.REPAIR_ETCD_DATA_DIR) {
    return buildK8sEtcdRecoverApprovalPayload({
      node_id: nodeId,
      allow_clean_rebootstrap_on_unrecoverable:
        normalized.allow_clean_rebootstrap_on_unrecoverable,
    });
  }
  return {
    action: normalized,
    node_id: nodeId,
  };
}

export function buildK8sRescueApprovalHelper(
  nodeId: string,
  action: K8sRemediationAction,
): ApprovalHelperBundle {
  return buildApprovalHelper(
    resolveK8sRescueActionKind(action),
    nodeId,
    buildK8sRescueApprovalPayload(nodeId, action),
  );
}

export function buildHostSystemdStopApprovalPayload(
  nodeId: string,
  unit: string,
): { action: typeof SYSTEMD_ACTION.STOP; node_id: string; unit: string } {
  return {
    action: SYSTEMD_ACTION.STOP,
    node_id: nodeId,
    unit: unit.trim(),
  };
}

export function buildHostSystemdStopApprovalHelper(
  nodeId: string,
  unit: string,
): ApprovalHelperBundle {
  return buildApprovalHelper(
    FOUR_EYES_ACTION.HOST_SYSTEMD_STOP,
    nodeId,
    buildHostSystemdStopApprovalPayload(nodeId, unit),
  );
}

export function isAllowlistForbiddenError(err: unknown): boolean {
  if (!(err instanceof ApiError)) return false;
  if (err.status !== 403 && err.code !== 'FORBIDDEN') return false;
  const msg = err.message.toLowerCase();
  return (
    msg.includes('agent_allowed_k8s_remediations') ||
    msg.includes('agent_allowed_systemd_units') ||
    msg.includes('allowlist') ||
    msg.includes('not listed')
  );
}

export function k8sCertStatusLabel(rawStatus: string): string {
  switch (rawStatus.trim().toLowerCase()) {
    case K8S_CERT_STATUS.OK:
      return 'OK';
    case K8S_CERT_STATUS.EXPIRING_SOON:
      return 'Expiring Soon';
    case K8S_CERT_STATUS.CRITICAL:
      return 'Critical';
    case K8S_CERT_STATUS.EXPIRED:
      return 'Expired';
    case K8S_CERT_STATUS.INVALID:
      return 'Invalid';
    default:
      return rawStatus;
  }
}

export function k8sCertStatusTone(
  rawStatus: string,
): 'online' | 'warning' | 'offline' | 'neutral' {
  switch (rawStatus.trim().toLowerCase()) {
    case K8S_CERT_STATUS.OK:
      return 'online';
    case K8S_CERT_STATUS.EXPIRING_SOON:
      return 'warning';
    case K8S_CERT_STATUS.CRITICAL:
    case K8S_CERT_STATUS.EXPIRED:
    case K8S_CERT_STATUS.INVALID:
      return 'offline';
    default:
      return 'neutral';
  }
}

export async function getHostJournal(
  nodeId: string,
  unit: string,
  lines = K8S_RESCUE_DEFAULT_JOURNAL_LINES,
  signal?: AbortSignal,
): Promise<ApiEnvelope<HostJournalResponse>> {
  const cleanUnit = unit.trim();
  const unitErr = validateSystemdUnitName(cleanUnit);
  if (unitErr) {
    throw new ApiError({
      status: isPermanentlyDeniedSystemdUnit(cleanUnit) ? 403 : 400,
      code: isPermanentlyDeniedSystemdUnit(cleanUnit) ? 'FORBIDDEN' : 'INVALID_INPUT',
      message: unitErr,
      requestId: 'client-validation',
    });
  }
  const boundedLines = Math.min(
    JOURNAL_MAX_LINES,
    Math.max(JOURNAL_MIN_LINES, Math.trunc(lines || K8S_RESCUE_DEFAULT_JOURNAL_LINES)),
  );
  const params = new URLSearchParams({
    unit: cleanUnit,
    lines: String(boundedLines),
  });
  return apiClient.request<HostJournalResponse>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/journal?${params.toString()}`,
    { method: 'GET', signal },
  );
}

export function buildHostJournalStreamUrl(
  nodeId: string,
  unit: string,
  lines = K8S_RESCUE_DEFAULT_JOURNAL_LINES,
  follow = true,
): string {
  const cleanUnit = unit.trim();
  const boundedLines = Math.min(
    JOURNAL_MAX_LINES,
    Math.max(JOURNAL_MIN_LINES, Math.trunc(lines || K8S_RESCUE_DEFAULT_JOURNAL_LINES)),
  );
  const params = new URLSearchParams({
    unit: cleanUnit,
    lines: String(boundedLines),
    follow: follow ? 'true' : 'false',
  });
  return `/api/v1/hosts/${encodeURIComponent(nodeId)}/journal/stream?${params.toString()}`;
}

export async function runHostSystemdOp(
  nodeId: string,
  payload: HostSystemdOpRequest,
  opts?: {
    stepUpToken?: string;
    approvalRequestId?: string;
    signal?: AbortSignal;
  },
): Promise<ApiEnvelope<HostSystemdOpResponse>> {
  const cleanUnit = payload.unit.trim();
  const unitErr = validateSystemdUnitName(cleanUnit);
  if (unitErr) {
    throw new ApiError({
      status: isPermanentlyDeniedSystemdUnit(cleanUnit) ? 403 : 400,
      code: isPermanentlyDeniedSystemdUnit(cleanUnit) ? 'FORBIDDEN' : 'INVALID_INPUT',
      message: unitErr,
      requestId: 'client-validation',
    });
  }
  const isStatus = payload.action === SYSTEMD_ACTION.STATUS;
  return apiClient.request<HostSystemdOpResponse>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/systemd`,
    {
      method: 'POST',
      body: JSON.stringify({ unit: cleanUnit, action: payload.action }),
      signal: opts?.signal,
      ...(isStatus
        ? {}
        : {
            stepUpToken: opts?.stepUpToken,
            approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
            stepUpAction: STEP_UP_ACTION.SYSTEMD_OP,
            stepUpTargetId: nodeId,
            stepUpSummary: `Systemd ${payload.action} ${cleanUnit}`,
          }),
    },
  );
}

export async function inspectK8sNodeHealth(
  nodeId: string,
  opts?: { journalLines?: number; signal?: AbortSignal },
): Promise<ApiEnvelope<K8sNodeHealthSnapshot>> {
  const lines = Math.min(
    K8S_RESCUE_MAX_JOURNAL_LINES,
    Math.max(
      JOURNAL_MIN_LINES,
      Math.trunc(opts?.journalLines ?? K8S_RESCUE_DEFAULT_JOURNAL_LINES),
    ),
  );
  return apiClient.request<K8sNodeHealthSnapshot>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/k8s-rescue/inspect`,
    {
      method: 'POST',
      body: JSON.stringify({ journal_lines: lines }),
      signal: opts?.signal,
    },
  );
}

export async function remediateK8sNode(
  nodeId: string,
  action: K8sRemediationAction,
  opts?: {
    stepUpToken?: string;
    approvalRequestId?: string;
    signal?: AbortSignal;
  },
): Promise<ApiEnvelope<K8sNodeRemediationResult>> {
  const normalizedAction = normalizeK8sRemediationAction(action);
  const stepUpAction =
    normalizedAction.kind === K8S_REMEDIATION_KIND.REPAIR_ETCD_DATA_DIR
      ? STEP_UP_ACTION.K8S_ETCD_RECOVER
      : STEP_UP_ACTION.K8S_RESCUE;
  return apiClient.request<K8sNodeRemediationResult>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/k8s-rescue/remediate`,
    {
      method: 'POST',
      body: JSON.stringify({ action: normalizedAction }),
      signal: opts?.signal,
      stepUpToken: opts?.stepUpToken,
      approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
      stepUpAction,
      stepUpTargetId: nodeId,
      stepUpSummary: formatK8sRemediationLabel(normalizedAction),
    },
  );
}
