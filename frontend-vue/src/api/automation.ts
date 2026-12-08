import { apiClient, type ApiEnvelope } from '@/api/client';
import type { AlertSeverity } from '@/api/alerts';
import type { PlaybookSystemdAction } from '@/api/k8sRescue';

export const PLAYBOOK_COMMAND_KIND = {
  RESTART_CONTAINER: 'restart_container',
  SCALE_SWARM_SERVICE: 'scale_swarm_service',
  RUN_BACKUP: 'run_backup',
  INSPECT_HOST: 'inspect_host',
  READ_JOURNAL: 'read_journal',
  SYSTEMD_OP: 'systemd_op',
} as const;

export const ALLOWED_PLAYBOOK_COMMANDS = [
  PLAYBOOK_COMMAND_KIND.RESTART_CONTAINER,
  PLAYBOOK_COMMAND_KIND.SCALE_SWARM_SERVICE,
  PLAYBOOK_COMMAND_KIND.RUN_BACKUP,
  PLAYBOOK_COMMAND_KIND.INSPECT_HOST,
  PLAYBOOK_COMMAND_KIND.READ_JOURNAL,
  PLAYBOOK_COMMAND_KIND.SYSTEMD_OP,
] as const;

export type PlaybookCommandKind = (typeof ALLOWED_PLAYBOOK_COMMANDS)[number];
export type PlaybookTriggerKind = 'incident' | 'node_offline' | 'cron';

export const MIN_COOLDOWN_SECS = 60;
export const MAX_COOLDOWN_SECS = 86_400;
export const DEFAULT_COOLDOWN_SECS = 300;

export type PlaybookCommand =
  | { kind: typeof PLAYBOOK_COMMAND_KIND.RESTART_CONTAINER; node_id: string; container_id: string }
  | { kind: typeof PLAYBOOK_COMMAND_KIND.SCALE_SWARM_SERVICE; node_id: string; service_id: string; replicas: number }
  | { kind: typeof PLAYBOOK_COMMAND_KIND.RUN_BACKUP; policy_id: string }
  | { kind: typeof PLAYBOOK_COMMAND_KIND.INSPECT_HOST; node_id: string }
  | { kind: typeof PLAYBOOK_COMMAND_KIND.READ_JOURNAL; node_id: string; unit: string; lines: number }
  | { kind: typeof PLAYBOOK_COMMAND_KIND.SYSTEMD_OP; node_id: string; unit: string; action: PlaybookSystemdAction };

export interface PlaybookTriggerFilter {
  cooldown_secs?: number;
  severity?: AlertSeverity | null;
  node_id?: string | null;
  rule_id?: string | null;
  cron_expr?: string | null;
}

export interface PlaybookDto {
  id: string;
  workspace_id: string;
  name: string;
  trigger_kind: PlaybookTriggerKind;
  trigger_filter: PlaybookTriggerFilter;
  compiled_command: PlaybookCommand;
  pre_approved: boolean;
  enabled: boolean;
  next_run_at: string | null;
  locked_until: string | null;
  last_triggered_at: string | null;
  created_at: string;
}

export interface CreatePlaybookRequest {
  name: string;
  trigger_kind: PlaybookTriggerKind;
  trigger_filter?: PlaybookTriggerFilter;
  cron_expr?: string;
  compiled_command: PlaybookCommand;
  pre_approved?: boolean;
  enabled?: boolean;
}

export interface UpdatePlaybookRequest {
  name?: string;
  trigger_kind?: PlaybookTriggerKind;
  trigger_filter?: PlaybookTriggerFilter;
  cron_expr?: string;
  compiled_command?: PlaybookCommand;
  pre_approved?: boolean;
  enabled?: boolean;
}

export interface PlaybookExecutionDto {
  playbook_id: string;
  playbook_name: string;
  trigger_source: string;
  command_kind: PlaybookCommandKind | string;
  status: string;
  duration_ms: number;
  output: string | null;
  detail: Record<string, unknown> | null;
}

export interface ListPlaybooksFilter {
  cursor?: string;
  limit?: number;
  trigger_kind?: PlaybookTriggerKind;
  enabled?: boolean;
  q?: string;
}

export async function listPlaybooks(
  filter: ListPlaybooksFilter = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<PlaybookDto[]>> {
  const params = new URLSearchParams();
  if (filter.cursor) params.set('cursor', filter.cursor);
  params.set('limit', String(Math.min(100, Math.max(1, filter.limit ?? 100))));
  if (filter.trigger_kind) params.set('trigger_kind', filter.trigger_kind);
  if (filter.enabled !== undefined) params.set('enabled', String(filter.enabled));
  if (filter.q) params.set('q', filter.q);
  return apiClient.request<PlaybookDto[]>(`/api/v1/automation/playbooks?${params.toString()}`, {
    method: 'GET',
    signal,
  });
}

export async function createPlaybook(payload: CreatePlaybookRequest): Promise<ApiEnvelope<PlaybookDto>> {
  return apiClient.request<PlaybookDto>('/api/v1/automation/playbooks', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function updatePlaybook(
  id: string,
  payload: UpdatePlaybookRequest,
): Promise<ApiEnvelope<PlaybookDto>> {
  return apiClient.request<PlaybookDto>(`/api/v1/automation/playbooks/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(payload),
  });
}

export async function deletePlaybook(id: string): Promise<ApiEnvelope<{ id: string; deleted: boolean }>> {
  return apiClient.request<{ id: string; deleted: boolean }>(
    `/api/v1/automation/playbooks/${encodeURIComponent(id)}`,
    { method: 'DELETE' },
  );
}

export async function triggerPlaybook(id: string): Promise<ApiEnvelope<PlaybookExecutionDto>> {
  return apiClient.request<PlaybookExecutionDto>(
    `/api/v1/automation/playbooks/${encodeURIComponent(id)}/trigger`,
    { method: 'POST' },
  );
}

export interface ExecutionHistoryEntry {
  id: string;
  playbookName: string;
  commandKind: string;
  nodeLabel: string;
  triggerSource: string;
  durationMs: number | null;
  status: string;
  occurredAt: string;
  compiledCommand: unknown;
  output: string | null;
  error: string | null;
  detail: unknown;
}

export function mapAuditEventToExecution(
  ev: { id: string; action: string; target_id: string; occurred_at: string; metadata: Record<string, unknown> },
  hostNames: Map<string, string>,
): ExecutionHistoryEntry {
  const meta = ev.metadata ?? {};
  const nodeId = typeof meta.node_id === 'string' ? meta.node_id : null;
  const status =
    typeof meta.status === 'string'
      ? meta.status
      : ev.action === 'automation.playbook.failed'
        ? 'failed'
        : ev.action === 'automation.skipped_unapproved'
          ? 'pending'
          : 'succeeded';
  return {
    id: ev.id,
    playbookName: typeof meta.playbook_name === 'string' ? meta.playbook_name : ev.target_id,
    commandKind: typeof meta.command_kind === 'string' ? meta.command_kind : ev.action,
    nodeLabel: nodeId ? (hostNames.get(nodeId) ?? nodeId.slice(0, 8)) : 'workspace',
    triggerSource: typeof meta.trigger_source === 'string' ? meta.trigger_source : 'audit',
    durationMs: typeof meta.duration_ms === 'number' ? meta.duration_ms : null,
    status,
    occurredAt: ev.occurred_at,
    compiledCommand: meta.compiled_command ?? null,
    output: typeof meta.output === 'string' ? meta.output : null,
    error: typeof meta.error === 'string' ? meta.error : typeof meta.reason === 'string' ? meta.reason : null,
    detail: meta.detail ?? null,
  };
}
