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
  'iam.role.mutate': 'Mutate IAM Role',
  'iam.role.delete': 'Delete IAM Role',
  'iam.member_policy.update': 'Update Member IAM Policy',
  'git_provider.mutate': 'Mutate Git Provider / Webhook',
  'git_provider.delete': 'Delete Git Provider',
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
