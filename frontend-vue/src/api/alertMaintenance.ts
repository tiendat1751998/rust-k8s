import { apiClient, type ApiEnvelope } from '@/api/client';

export const MAINTENANCE_SCOPE_KIND = {
  WORKSPACE: 'workspace',
  CLUSTER: 'cluster',
  NODE: 'node',
  DEPLOY_APP: 'deploy_app',
} as const;
export type MaintenanceScopeKind =
  (typeof MAINTENANCE_SCOPE_KIND)[keyof typeof MAINTENANCE_SCOPE_KIND];

export const MAINTENANCE_SOURCE_KIND = {
  MANUAL: 'manual',
  SCHEDULED: 'scheduled',
  AUTO_DEPLOY: 'auto_deploy',
  AUTO_DRAIN: 'auto_drain',
} as const;
export type MaintenanceSourceKind =
  (typeof MAINTENANCE_SOURCE_KIND)[keyof typeof MAINTENANCE_SOURCE_KIND];

export const MIN_MAINTENANCE_DURATION_SECS = 60;
export const MAX_MAINTENANCE_DURATION_SECS = 86_400;
export const MAX_MAINTENANCE_NAME_LEN = 128;
export const MAX_MAINTENANCE_REASON_LEN = 512;
export const MAX_MAINTENANCE_CRON_LEN = 128;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export interface MaintenanceWindowDto {
  id: string;
  workspace_id: string;
  name: string;
  scope_kind: MaintenanceScopeKind;
  scope_target_id: string | null;
  reason: string;
  source_kind: MaintenanceSourceKind;
  starts_at: string;
  ends_at: string | null;
  cron_expr: string | null;
  duration_secs: number | null;
  next_run_at: string | null;
  created_by: string | null;
  cancelled_at: string | null;
  created_at: string;
  active: boolean;
}

export interface CreateMaintenanceWindowRequest {
  name: string;
  scope_kind: MaintenanceScopeKind;
  scope_target_id?: string | null;
  reason?: string;
  source_kind?: MaintenanceSourceKind;
  starts_at?: string;
  ends_at?: string | null;
  cron_expr?: string | null;
  duration_secs?: number | null;
}

export interface UpdateMaintenanceWindowRequest {
  name?: string;
  scope_kind?: MaintenanceScopeKind;
  scope_target_id?: string | null;
  reason?: string;
  source_kind?: MaintenanceSourceKind;
  starts_at?: string;
  ends_at?: string | null;
  cron_expr?: string | null;
  duration_secs?: number | null;
}

export interface ListMaintenanceWindowsFilter {
  active_only?: boolean;
}

export interface MaintenanceWindowDraftInput {
  name: string;
  scope_kind: MaintenanceScopeKind;
  scope_target_id?: string | null;
  reason?: string;
  source_kind: MaintenanceSourceKind;
  starts_at?: string | null;
  ends_at?: string | null;
  cron_expr?: string | null;
  duration_secs?: number | null;
}

export function isMaintenanceWindowUserEditable(win: MaintenanceWindowDto): boolean {
  if (win.cancelled_at !== null) return false;
  return (
    win.source_kind === MAINTENANCE_SOURCE_KIND.MANUAL ||
    win.source_kind === MAINTENANCE_SOURCE_KIND.SCHEDULED
  );
}

export function maintenanceScopeLabel(scope: MaintenanceScopeKind): string {
  switch (scope) {
    case MAINTENANCE_SCOPE_KIND.WORKSPACE:
      return 'Workspace';
    case MAINTENANCE_SCOPE_KIND.CLUSTER:
      return 'Cluster';
    case MAINTENANCE_SCOPE_KIND.NODE:
      return 'Node';
    case MAINTENANCE_SCOPE_KIND.DEPLOY_APP:
      return 'Deploy App';
  }
}

export function maintenanceSourceLabel(source: MaintenanceSourceKind): string {
  switch (source) {
    case MAINTENANCE_SOURCE_KIND.MANUAL:
      return 'Manual';
    case MAINTENANCE_SOURCE_KIND.SCHEDULED:
      return 'Scheduled';
    case MAINTENANCE_SOURCE_KIND.AUTO_DEPLOY:
      return 'Auto Deploy';
    case MAINTENANCE_SOURCE_KIND.AUTO_DRAIN:
      return 'Auto Drain';
  }
}

export function validateMaintenanceWindowDraft(input: MaintenanceWindowDraftInput): string | null {
  const cleanName = input.name.trim();
  if (!cleanName || cleanName.length > MAX_MAINTENANCE_NAME_LEN) {
    return `Window name must be 1 to ${MAX_MAINTENANCE_NAME_LEN} characters.`;
  }
  if ((input.reason ?? '').length > MAX_MAINTENANCE_REASON_LEN) {
    return `Reason must be at most ${MAX_MAINTENANCE_REASON_LEN} characters.`;
  }
  const cleanTarget = (input.scope_target_id ?? '').trim();
  if (input.scope_kind === MAINTENANCE_SCOPE_KIND.WORKSPACE) {
    if (cleanTarget) {
      return 'Workspace-scoped maintenance windows must not specify a target ID.';
    }
  } else if (!cleanTarget || !UUID_RE.test(cleanTarget)) {
    return `A valid ${maintenanceScopeLabel(input.scope_kind)} target UUID is required.`;
  }

  if (input.source_kind === MAINTENANCE_SOURCE_KIND.SCHEDULED) {
    const cleanCron = (input.cron_expr ?? '').trim();
    if (!cleanCron || cleanCron.length > MAX_MAINTENANCE_CRON_LEN) {
      return 'A 5-field UTC cron expression is required for scheduled maintenance windows.';
    }
    const fields = cleanCron.split(/\s+/).filter(Boolean);
    if (fields.length !== 5) {
      return 'Cron expression must have exactly 5 whitespace-separated fields (UTC).';
    }
    const dur = input.duration_secs ?? Number.NaN;
    if (
      !Number.isInteger(dur) ||
      dur < MIN_MAINTENANCE_DURATION_SECS ||
      dur > MAX_MAINTENANCE_DURATION_SECS
    ) {
      return `Scheduled window duration must be ${MIN_MAINTENANCE_DURATION_SECS} to ${MAX_MAINTENANCE_DURATION_SECS} seconds.`;
    }
    return null;
  }

  if (input.source_kind === MAINTENANCE_SOURCE_KIND.MANUAL) {
    const hasEnd = Boolean((input.ends_at ?? '').trim());
    const hasDur = input.duration_secs !== null && input.duration_secs !== undefined;
    if (!hasEnd && !hasDur) {
      return 'Manual maintenance windows require an end time or duration.';
    }
    if (hasDur) {
      const dur = Number(input.duration_secs);
      if (
        !Number.isInteger(dur) ||
        dur < MIN_MAINTENANCE_DURATION_SECS ||
        dur > MAX_MAINTENANCE_DURATION_SECS
      ) {
        return `Duration must be ${MIN_MAINTENANCE_DURATION_SECS} to ${MAX_MAINTENANCE_DURATION_SECS} seconds.`;
      }
    }
    if (hasEnd && input.starts_at) {
      const startMs = Date.parse(input.starts_at);
      const endMs = Date.parse(input.ends_at ?? '');
      if (Number.isNaN(endMs) || (!Number.isNaN(startMs) && endMs <= startMs)) {
        return 'End time must be after start time.';
      }
    }
    return null;
  }

  return 'Only manual or scheduled maintenance windows can be created or edited.';
}

export async function listMaintenanceWindows(
  filter: ListMaintenanceWindowsFilter = {},
  signal?: AbortSignal,
): Promise<ApiEnvelope<MaintenanceWindowDto[]>> {
  const params = new URLSearchParams();
  if (filter.active_only !== undefined) {
    params.set('active_only', filter.active_only ? 'true' : 'false');
  }
  const qs = params.toString();
  return apiClient.request<MaintenanceWindowDto[]>(
    `/api/v1/alerts/maintenance-windows${qs ? `?${qs}` : ''}`,
    { method: 'GET', signal },
  );
}

export async function createMaintenanceWindow(
  payload: CreateMaintenanceWindowRequest,
  signal?: AbortSignal,
): Promise<ApiEnvelope<MaintenanceWindowDto>> {
  return apiClient.request<MaintenanceWindowDto>('/api/v1/alerts/maintenance-windows', {
    method: 'POST',
    body: JSON.stringify(payload),
    signal,
  });
}

export async function updateMaintenanceWindow(
  id: string,
  payload: UpdateMaintenanceWindowRequest,
  signal?: AbortSignal,
): Promise<ApiEnvelope<MaintenanceWindowDto>> {
  return apiClient.request<MaintenanceWindowDto>(
    `/api/v1/alerts/maintenance-windows/${encodeURIComponent(id)}`,
    {
      method: 'PUT',
      body: JSON.stringify(payload),
      signal,
    },
  );
}

export async function deleteMaintenanceWindow(
  id: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<MaintenanceWindowDto>> {
  return apiClient.request<MaintenanceWindowDto>(
    `/api/v1/alerts/maintenance-windows/${encodeURIComponent(id)}`,
    {
      method: 'DELETE',
      signal,
    },
  );
}
