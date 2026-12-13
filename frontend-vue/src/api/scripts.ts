import { ACTION_SCRIPT_SCHEDULE_MUTATE } from '@/api/approvals';
import { apiClient, requireWorkspaceId, type ApiEnvelope } from '@/api/client';
import { validateHostFilePathClient } from '@/api/hostFiles';

export const NIL_SCRIPT_TEMPLATE_ID = ['00000000', '0000', '0000', '0000', '000000000000'].join('-');

export const MAX_SCRIPT_BODY_BYTES = 64 * 1024;
export const MIN_SCRIPT_TIMEOUT_SECS = 1;
export const DEFAULT_SCRIPT_TIMEOUT_SECS = 60;
export const MAX_SCRIPT_TIMEOUT_SECS = 300;
export const MAX_SCRIPT_TARGETS = 200;
export const SCRIPT_RUN_POLL_INTERVAL_MS = 1000;
export const ACTION_SCRIPT_RUN = 'automation.script_run';

export const SCRIPT_SHELL = {
  SH: 'sh',
  BASH: 'bash',
} as const;

export type ScriptShellKind = (typeof SCRIPT_SHELL)[keyof typeof SCRIPT_SHELL];

export const SCRIPT_RUN_STATUS = {
  RUNNING: 'running',
  SUCCEEDED: 'succeeded',
  PARTIAL_FAILURE: 'partial_failure',
  FAILED: 'failed',
  CANCELLED: 'cancelled',
} as const;

export type ScriptRunStatus =
  (typeof SCRIPT_RUN_STATUS)[keyof typeof SCRIPT_RUN_STATUS];

export const SCRIPT_TARGET_STATUS = {
  PENDING: 'pending',
  RUNNING: 'running',
  SUCCEEDED: 'succeeded',
  FAILED: 'failed',
  TIMED_OUT: 'timed_out',
  CANCELLED: 'cancelled',
  UNREACHABLE: 'unreachable',
} as const;

export type ScriptTargetStatus =
  (typeof SCRIPT_TARGET_STATUS)[keyof typeof SCRIPT_TARGET_STATUS];

export interface ScriptTemplateDto {
  id: string;
  workspace_id: string;
  name: string;
  description?: string | null;
  shell: ScriptShellKind;
  script_body: string;
  timeout_secs: number;
  working_dir?: string | null;
  cron_expr?: string | null;
  cron_enabled?: boolean;
  cron_target_node_ids?: string[];
  schedule_actor_id?: string | null;
  last_scheduled_run_at?: string | null;
  next_run_at?: string | null;
  created_by?: string | null;
  created_at: string;
  updated_at: string;
}

export interface ScriptRunSummaryDto {
  id: string;
  workspace_id: string;
  template_id?: string | null;
  name: string;
  shell: ScriptShellKind;
  script_sha256: string;
  timeout_secs: number;
  working_dir?: string | null;
  status: ScriptRunStatus;
  target_count: number;
  succeeded_count: number;
  failed_count: number;
  owner_replica_id: string;
  triggered_by?: string | null;
  started_at: string;
  finished_at?: string | null;
}

export interface ScriptRunTargetDto {
  id: string;
  run_id: string;
  node_id?: string | null;
  hostname: string;
  status: ScriptTargetStatus;
  exit_code?: number | null;
  stdout_text: string;
  stderr_text: string;
  stdout_truncated: boolean;
  stderr_truncated: boolean;
  duration_ms?: number | null;
  error_message?: string | null;
  started_at?: string | null;
  finished_at?: string | null;
}

export interface ScriptRunDetailDto extends ScriptRunSummaryDto {
  script_body: string;
  targets: ScriptRunTargetDto[];
}

export interface CreateScriptTemplateRequest {
  name: string;
  description?: string | null;
  shell: ScriptShellKind;
  script_body: string;
  timeout_secs: number;
  working_dir?: string | null;
  cron_expr?: string | null;
  cron_enabled?: boolean;
  cron_target_node_ids?: string[];
}

export interface UpdateScriptTemplateRequest {
  name?: string;
  description?: string | null;
  clear_description?: boolean;
  shell?: ScriptShellKind;
  script_body?: string;
  timeout_secs?: number;
  working_dir?: string | null;
  clear_working_dir?: boolean;
  cron_expr?: string | null;
  clear_cron_expr?: boolean;
  cron_enabled?: boolean;
  cron_target_node_ids?: string[];
}

export interface ScriptTemplateMutateOptions {
  stepUpToken?: string;
  approvalRequestId?: string;
  signal?: AbortSignal;
}

export interface RunScriptRequest {
  template_id?: string | null;
  name?: string;
  shell?: ScriptShellKind;
  script_body?: string;
  timeout_secs?: number;
  working_dir?: string | null;
  node_ids: string[];
}

export function isTerminalScriptRunStatus(st: ScriptRunStatus | string): boolean {
  return st !== SCRIPT_RUN_STATUS.RUNNING;
}

export function isTerminalScriptTargetStatus(st: ScriptTargetStatus | string): boolean {
  return st !== SCRIPT_TARGET_STATUS.PENDING && st !== SCRIPT_TARGET_STATUS.RUNNING;
}

export function scriptRunStatusLabel(st: ScriptRunStatus | string): string {
  switch (st) {
    case SCRIPT_RUN_STATUS.RUNNING:
      return 'Running';
    case SCRIPT_RUN_STATUS.SUCCEEDED:
      return 'Succeeded';
    case SCRIPT_RUN_STATUS.PARTIAL_FAILURE:
      return 'Partial Failure';
    case SCRIPT_RUN_STATUS.FAILED:
      return 'Failed';
    case SCRIPT_RUN_STATUS.CANCELLED:
      return 'Cancelled';
    default:
      return st;
  }
}

export function scriptRunStatusTone(
  st: ScriptRunStatus | string,
): 'online' | 'warning' | 'offline' | 'neutral' {
  switch (st) {
    case SCRIPT_RUN_STATUS.SUCCEEDED:
      return 'online';
    case SCRIPT_RUN_STATUS.RUNNING:
    case SCRIPT_RUN_STATUS.PARTIAL_FAILURE:
      return 'warning';
    case SCRIPT_RUN_STATUS.FAILED:
      return 'offline';
    default:
      return 'neutral';
  }
}

export function scriptTargetStatusLabel(st: ScriptTargetStatus | string): string {
  switch (st) {
    case SCRIPT_TARGET_STATUS.PENDING:
      return 'Pending';
    case SCRIPT_TARGET_STATUS.RUNNING:
      return 'Running';
    case SCRIPT_TARGET_STATUS.SUCCEEDED:
      return 'Succeeded';
    case SCRIPT_TARGET_STATUS.FAILED:
      return 'Failed';
    case SCRIPT_TARGET_STATUS.TIMED_OUT:
      return 'Timed Out';
    case SCRIPT_TARGET_STATUS.CANCELLED:
      return 'Cancelled';
    case SCRIPT_TARGET_STATUS.UNREACHABLE:
      return 'Unreachable';
    default:
      return st;
  }
}

export function scriptTargetStatusTone(
  st: ScriptTargetStatus | string,
): 'online' | 'warning' | 'offline' | 'neutral' {
  switch (st) {
    case SCRIPT_TARGET_STATUS.SUCCEEDED:
      return 'online';
    case SCRIPT_TARGET_STATUS.PENDING:
    case SCRIPT_TARGET_STATUS.RUNNING:
    case SCRIPT_TARGET_STATUS.TIMED_OUT:
      return 'warning';
    case SCRIPT_TARGET_STATUS.FAILED:
    case SCRIPT_TARGET_STATUS.UNREACHABLE:
      return 'offline';
    default:
      return 'neutral';
  }
}

export function buildScriptRunApprovalPayload(opts: {
  shell: ScriptShellKind;
  scriptSha256: string;
  timeoutSecs: number;
  workingDir?: string | null;
  nodeIds: string[];
}): Record<string, unknown> {
  const sortedNodeIds = [...new Set(opts.nodeIds)].sort();
  const cleanDir = opts.workingDir?.trim() || null;
  return {
    shell: opts.shell,
    script_sha256: opts.scriptSha256,
    timeout_secs: Math.trunc(opts.timeoutSecs),
    working_dir: cleanDir,
    node_ids: sortedNodeIds,
  };
}

export function validateScriptSpecClient(opts: {
  scriptBody: string;
  timeoutSecs: number;
  workingDir?: string | null;
}): string | null {
  if (!opts.scriptBody.trim()) return 'Script body is required.';
  if (opts.scriptBody.includes('\0')) return 'Script body must not contain NUL bytes.';
  const bytes = new TextEncoder().encode(opts.scriptBody).byteLength;
  if (bytes > MAX_SCRIPT_BODY_BYTES) {
    return `Script body (${bytes} bytes) exceeds maximum ${MAX_SCRIPT_BODY_BYTES} bytes.`;
  }
  if (
    !Number.isInteger(opts.timeoutSecs) ||
    opts.timeoutSecs < MIN_SCRIPT_TIMEOUT_SECS ||
    opts.timeoutSecs > MAX_SCRIPT_TIMEOUT_SECS
  ) {
    return `Timeout must be an integer between ${MIN_SCRIPT_TIMEOUT_SECS} and ${MAX_SCRIPT_TIMEOUT_SECS} seconds.`;
  }
  const dir = opts.workingDir?.trim();
  if (dir) {
    return validateHostFilePathClient(dir);
  }
  return null;
}

export async function listScriptTemplates(
  opts?: { limit?: number; cursor?: string },
  signal?: AbortSignal,
): Promise<ApiEnvelope<ScriptTemplateDto[]>> {
  const params = new URLSearchParams();
  if (opts?.limit) params.set('limit', String(opts.limit));
  if (opts?.cursor) params.set('cursor', opts.cursor);
  const qs = params.toString();
  return apiClient.request<ScriptTemplateDto[]>(
    `/api/v1/automation/scripts/templates${qs ? `?${qs}` : ''}`,
    { method: 'GET', signal },
  );
}

export async function createScriptTemplate(
  req: CreateScriptTemplateRequest,
  opts?: ScriptTemplateMutateOptions,
): Promise<ApiEnvelope<ScriptTemplateDto>> {
  const cleanDir = req.working_dir?.trim() || undefined;
  const cleanDesc = req.description?.trim() || undefined;
  const cleanCron = req.cron_expr?.trim() || undefined;
  return apiClient.request<ScriptTemplateDto>('/api/v1/automation/scripts/templates', {
    method: 'POST',
    body: JSON.stringify({
      name: req.name.trim(),
      ...(cleanDesc ? { description: cleanDesc } : {}),
      shell: req.shell,
      script_body: req.script_body,
      timeout_secs: Math.trunc(req.timeout_secs),
      ...(cleanDir ? { working_dir: cleanDir } : {}),
      ...(cleanCron ? { cron_expr: cleanCron } : {}),
      ...(req.cron_enabled !== undefined ? { cron_enabled: req.cron_enabled } : {}),
      ...(req.cron_target_node_ids && req.cron_target_node_ids.length > 0
        ? { cron_target_node_ids: req.cron_target_node_ids }
        : {}),
    }),
    signal: opts?.signal,
    ...(opts?.stepUpToken ? { stepUpToken: opts.stepUpToken } : {}),
    ...(opts?.approvalRequestId?.trim() ? { approvalRequestId: opts.approvalRequestId.trim() } : {}),
    ...(req.cron_enabled
      ? {
          stepUpAction: ACTION_SCRIPT_SCHEDULE_MUTATE,
          stepUpTargetId: NIL_SCRIPT_TEMPLATE_ID,
          stepUpSummary: `Schedule Script Template (${req.name.trim()})`,
        }
      : {}),
  });
}

export async function updateScriptTemplate(
  id: string,
  req: UpdateScriptTemplateRequest,
  opts?: ScriptTemplateMutateOptions,
): Promise<ApiEnvelope<ScriptTemplateDto>> {
  return apiClient.request<ScriptTemplateDto>(
    `/api/v1/automation/scripts/templates/${encodeURIComponent(id)}`,
    {
      method: 'PUT',
      body: JSON.stringify(req),
      signal: opts?.signal,
      ...(opts?.stepUpToken ? { stepUpToken: opts.stepUpToken } : {}),
      ...(opts?.approvalRequestId?.trim() ? { approvalRequestId: opts.approvalRequestId.trim() } : {}),
      ...(opts?.stepUpToken || req.cron_enabled
        ? {
            stepUpAction: ACTION_SCRIPT_SCHEDULE_MUTATE,
            stepUpTargetId: id,
            stepUpSummary: `Update Scheduled Script (${id.slice(0, 8)})`,
          }
        : {}),
    },
  );
}

export async function deleteScriptTemplate(
  id: string,
): Promise<ApiEnvelope<{ id: string; deleted: boolean }>> {
  return apiClient.request<{ id: string; deleted: boolean }>(
    `/api/v1/automation/scripts/templates/${encodeURIComponent(id)}`,
    { method: 'DELETE' },
  );
}

export async function runHostScript(
  req: RunScriptRequest,
  opts?: { stepUpToken?: string; approvalRequestId?: string; signal?: AbortSignal },
): Promise<ApiEnvelope<ScriptRunDetailDto>> {
  const cleanName = req.name?.trim() || undefined;
  const hasWorkingDir = req.working_dir !== undefined;
  const cleanDir = hasWorkingDir ? (req.working_dir?.trim() ?? '') : undefined;
  return apiClient.request<ScriptRunDetailDto>('/api/v1/automation/scripts/run', {
    method: 'POST',
    body: JSON.stringify({
      ...(req.template_id ? { template_id: req.template_id } : {}),
      ...(cleanName ? { name: cleanName } : {}),
      ...(req.shell ? { shell: req.shell } : {}),
      ...(req.script_body !== undefined ? { script_body: req.script_body } : {}),
      ...(Number.isInteger(req.timeout_secs) ? { timeout_secs: req.timeout_secs } : {}),
      ...(hasWorkingDir ? { working_dir: cleanDir } : {}),
      node_ids: req.node_ids,
    }),
    signal: opts?.signal,
    stepUpToken: opts?.stepUpToken,
    approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
    stepUpAction: ACTION_SCRIPT_RUN,
    stepUpTargetId: requireWorkspaceId(),
    stepUpSummary: `Run Script on ${req.node_ids.length} Host${req.node_ids.length === 1 ? '' : 's'}`,
  });
}

export async function listScriptRuns(
  opts?: { limit?: number; cursor?: string },
  signal?: AbortSignal,
): Promise<ApiEnvelope<ScriptRunSummaryDto[]>> {
  const params = new URLSearchParams();
  if (opts?.limit) params.set('limit', String(opts.limit));
  if (opts?.cursor) params.set('cursor', opts.cursor);
  const qs = params.toString();
  return apiClient.request<ScriptRunSummaryDto[]>(
    `/api/v1/automation/scripts/runs${qs ? `?${qs}` : ''}`,
    { method: 'GET', signal },
  );
}

export async function getScriptRun(
  id: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<ScriptRunDetailDto>> {
  return apiClient.request<ScriptRunDetailDto>(
    `/api/v1/automation/scripts/runs/${encodeURIComponent(id)}`,
    { method: 'GET', signal },
  );
}

export async function cancelScriptRun(
  id: string,
): Promise<ApiEnvelope<ScriptRunDetailDto>> {
  return apiClient.request<ScriptRunDetailDto>(
    `/api/v1/automation/scripts/runs/${encodeURIComponent(id)}/cancel`,
    { method: 'POST' },
  );
}

export function buildHostScriptStreamUrl(nodeId: string, runId: string): string {
  return `/api/v1/hosts/${encodeURIComponent(nodeId.trim())}/scripts/${encodeURIComponent(runId.trim())}/stream`;
}
