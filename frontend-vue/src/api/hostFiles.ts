import { apiClient, type ApiEnvelope, type BlobDownloadResult } from '@/api/client';

export const MAX_HOST_FILE_EDIT_BYTES = 2 * 1024 * 1024;
export const MAX_HOST_FILE_TRANSFER_BYTES = 16 * 1024 * 1024;
export const MAX_HOST_FILE_PATH_LEN = 4096;
export const ACTION_HOST_FILE_MUTATE = 'host.file_mutate';
export const DEFAULT_HOST_FILES_PATH = '/etc';

export const QUICK_ROOT_PATHS = ['/etc', '/opt', '/var/log', '/srv', '/home', '/tmp'] as const;

export const HOST_FILE_ENTRY_KIND = {
  FILE: 'file',
  DIR: 'dir',
  SYMLINK: 'symlink',
  OTHER: 'other',
} as const;

export type HostFileEntryKind =
  (typeof HOST_FILE_ENTRY_KIND)[keyof typeof HOST_FILE_ENTRY_KIND];

export const DIFF_LINE_KIND = {
  CONTEXT: 'context',
  ADD: 'add',
  REMOVE: 'remove',
} as const;

export type DiffLineKind = (typeof DIFF_LINE_KIND)[keyof typeof DIFF_LINE_KIND];

export interface HostFileEntryDto {
  name: string;
  path: string;
  kind: HostFileEntryKind;
  size_bytes: number;
  mode: number;
  mode_octal: string;
  uid: number;
  gid: number;
  owner?: string | null;
  group?: string | null;
  modified_at?: string | null;
  is_symlink: boolean;
  symlink_target?: string | null;
}

export interface HostDirListing {
  path: string;
  entries: HostFileEntryDto[];
  truncated: boolean;
  total_entries: number;
}

export interface HostFileContentResponse {
  path: string;
  content_utf8: string | null;
  is_binary: boolean;
  size_bytes: number;
  sha256: string;
  mode: number;
  mode_octal: string;
  truncated: boolean;
}

export interface HostFileWriteResult {
  path: string;
  bytes_written: number;
  sha256: string;
  backup_path?: string | null;
  mode: number;
  mode_octal: string;
}

export interface WriteHostFileContentRequest {
  path: string;
  content_utf8: string;
  expected_sha256?: string | null;
  create_backup: boolean;
  mode?: number | null;
}

export interface CreateHostDirRequest {
  path: string;
  mode?: number | null;
}

export interface CreateHostDirResponse {
  path: string;
  created: boolean;
}

export interface DeleteHostPathResponse {
  path: string;
  deleted: boolean;
  recursive: boolean;
}

export interface PathBreadcrumbSegment {
  label: string;
  path: string;
}

export interface UnifiedDiffLine {
  kind: DiffLineKind;
  oldLine: number | null;
  newLine: number | null;
  text: string;
}

export interface UnifiedDiffSummary {
  lines: UnifiedDiffLine[];
  added: number;
  removed: number;
  unchanged: number;
}

export function normalizeHostPath(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return '/';
  const collapsed = trimmed.replace(/\/{2,}/g, '/');
  if (collapsed === '/') return '/';
  const withLead = collapsed.startsWith('/') ? collapsed : `/${collapsed}`;
  return withLead.length > 1 && withLead.endsWith('/') ? withLead.slice(0, -1) : withLead;
}

export function joinHostPath(dir: string, name: string): string {
  const base = normalizeHostPath(dir);
  const seg = name.trim().replace(/^\/+/, '');
  if (!seg) return base;
  return normalizeHostPath(base === '/' ? `/${seg}` : `${base}/${seg}`);
}

export function parentHostPath(path: string): string {
  const norm = normalizeHostPath(path);
  if (norm === '/') return '/';
  const idx = norm.lastIndexOf('/');
  return idx <= 0 ? '/' : norm.slice(0, idx);
}

export function splitPathBreadcrumbs(path: string): PathBreadcrumbSegment[] {
  const norm = normalizeHostPath(path);
  const crumbs: PathBreadcrumbSegment[] = [{ label: '/', path: '/' }];
  if (norm === '/') return crumbs;
  const parts = norm.slice(1).split('/').filter(Boolean);
  let acc = '';
  for (const part of parts) {
    acc += `/${part}`;
    crumbs.push({ label: part, path: acc });
  }
  return crumbs;
}

export function validateHostFilePathClient(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return 'Path is required.';
  if (trimmed.length > MAX_HOST_FILE_PATH_LEN) {
    return `Path exceeds maximum ${MAX_HOST_FILE_PATH_LEN} characters.`;
  }
  if (!trimmed.startsWith('/')) return 'Path must be absolute (start with /).';
  if (/[\x00-\x1f\x7f]/.test(trimmed)) return 'Path must not contain control characters.';
  if (trimmed.split(/[\\/]/).includes('..')) return "Path traversal ('..') is forbidden.";
  return null;
}

export async function sha256HexBytes(input: Uint8Array | string): Promise<string | null> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) return null;
  try {
    const raw = typeof input === 'string' ? new TextEncoder().encode(input) : input;
    const copy = new Uint8Array(raw.byteLength);
    copy.set(raw);
    const digest = await subtle.digest('SHA-256', copy.buffer);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  } catch {
    return null;
  }
}

export function buildHostFileWriteApprovalPayload(opts: {
  nodeId: string;
  path: string;
  contentSha256: string;
  expectedSha256?: string | null;
  createBackup: boolean;
  mode?: number | null;
}): Record<string, unknown> {
  return {
    op: 'write',
    node_id: opts.nodeId,
    path: normalizeHostPath(opts.path),
    content_sha256: opts.contentSha256,
    expected_sha256: opts.expectedSha256?.trim() || null,
    create_backup: opts.createBackup,
    mode: Number.isInteger(opts.mode) ? opts.mode : null,
  };
}

export function buildHostFileUploadApprovalPayload(opts: {
  nodeId: string;
  path: string;
  contentSha256: string;
  expectedSha256?: string | null;
  createBackup: boolean;
  mode?: number | null;
}): Record<string, unknown> {
  return {
    op: 'upload',
    node_id: opts.nodeId,
    path: normalizeHostPath(opts.path),
    content_sha256: opts.contentSha256,
    expected_sha256: opts.expectedSha256?.trim() || null,
    create_backup: opts.createBackup,
    mode: Number.isInteger(opts.mode) ? opts.mode : null,
  };
}

export function buildHostFileMkdirApprovalPayload(
  nodeId: string,
  path: string,
  mode?: number | null,
): Record<string, unknown> {
  return {
    op: 'mkdir',
    node_id: nodeId,
    path: normalizeHostPath(path),
    mode: Number.isInteger(mode) ? mode : null,
  };
}

export function buildHostFileDeleteApprovalPayload(
  nodeId: string,
  path: string,
  recursive: boolean,
): Record<string, unknown> {
  return {
    op: 'delete',
    node_id: nodeId,
    path: normalizeHostPath(path),
    recursive,
  };
}

const MAX_LCS_CELLS = 400_000;

function splitLinesPreservingBody(text: string): string[] {
  if (!text) return [];
  const normalized = text.replace(/\r\n/g, '\n');
  const raw = normalized.split('\n');
  if (raw.length > 0 && raw[raw.length - 1] === '') {
    raw.pop();
  }
  return raw;
}

export function computeUnifiedLineDiff(originalText: string, modifiedText: string): UnifiedDiffSummary {
  const oldLines = splitLinesPreservingBody(originalText);
  const newLines = splitLinesPreservingBody(modifiedText);
  const n = oldLines.length;
  const m = newLines.length;

  let prefix = 0;
  while (prefix < n && prefix < m && oldLines[prefix] === newLines[prefix]) {
    prefix += 1;
  }
  let suffix = 0;
  while (
    suffix < n - prefix &&
    suffix < m - prefix &&
    oldLines[n - 1 - suffix] === newLines[m - 1 - suffix]
  ) {
    suffix += 1;
  }

  const lines: UnifiedDiffLine[] = [];
  let added = 0;
  let removed = 0;
  let unchanged = 0;

  for (let i = 0; i < prefix; i += 1) {
    lines.push({ kind: DIFF_LINE_KIND.CONTEXT, oldLine: i + 1, newLine: i + 1, text: oldLines[i] });
    unchanged += 1;
  }

  const midOld = oldLines.slice(prefix, n - suffix);
  const midNew = newLines.slice(prefix, m - suffix);
  const aLen = midOld.length;
  const bLen = midNew.length;

  if (aLen === 0 && bLen === 0) {
    // Identical content.
  } else if (aLen * bLen <= MAX_LCS_CELLS) {
    const dp = new Int32Array((aLen + 1) * (bLen + 1));
    const stride = bLen + 1;
    for (let i = aLen - 1; i >= 0; i -= 1) {
      for (let j = bLen - 1; j >= 0; j -= 1) {
        if (midOld[i] === midNew[j]) {
          dp[i * stride + j] = dp[(i + 1) * stride + (j + 1)] + 1;
        } else {
          const down = dp[(i + 1) * stride + j];
          const right = dp[i * stride + (j + 1)];
          dp[i * stride + j] = down >= right ? down : right;
        }
      }
    }
    let i = 0;
    let j = 0;
    while (i < aLen && j < bLen) {
      if (midOld[i] === midNew[j]) {
        lines.push({
          kind: DIFF_LINE_KIND.CONTEXT,
          oldLine: prefix + i + 1,
          newLine: prefix + j + 1,
          text: midOld[i],
        });
        unchanged += 1;
        i += 1;
        j += 1;
      } else if (dp[(i + 1) * stride + j] >= dp[i * stride + (j + 1)]) {
        lines.push({ kind: DIFF_LINE_KIND.REMOVE, oldLine: prefix + i + 1, newLine: null, text: midOld[i] });
        removed += 1;
        i += 1;
      } else {
        lines.push({ kind: DIFF_LINE_KIND.ADD, oldLine: null, newLine: prefix + j + 1, text: midNew[j] });
        added += 1;
        j += 1;
      }
    }
    while (i < aLen) {
      lines.push({ kind: DIFF_LINE_KIND.REMOVE, oldLine: prefix + i + 1, newLine: null, text: midOld[i] });
      removed += 1;
      i += 1;
    }
    while (j < bLen) {
      lines.push({ kind: DIFF_LINE_KIND.ADD, oldLine: null, newLine: prefix + j + 1, text: midNew[j] });
      added += 1;
      j += 1;
    }
  } else {
    for (let i = 0; i < aLen; i += 1) {
      lines.push({ kind: DIFF_LINE_KIND.REMOVE, oldLine: prefix + i + 1, newLine: null, text: midOld[i] });
      removed += 1;
    }
    for (let j = 0; j < bLen; j += 1) {
      lines.push({ kind: DIFF_LINE_KIND.ADD, oldLine: null, newLine: prefix + j + 1, text: midNew[j] });
      added += 1;
    }
  }

  for (let k = 0; k < suffix; k += 1) {
    const oldIdx = n - suffix + k;
    const newIdx = m - suffix + k;
    lines.push({ kind: DIFF_LINE_KIND.CONTEXT, oldLine: oldIdx + 1, newLine: newIdx + 1, text: oldLines[oldIdx] });
    unchanged += 1;
  }

  return { lines, added, removed, unchanged };
}

export async function listHostDir(
  nodeId: string,
  path = DEFAULT_HOST_FILES_PATH,
  signal?: AbortSignal,
): Promise<ApiEnvelope<HostDirListing>> {
  const params = new URLSearchParams({ path: normalizeHostPath(path) });
  return apiClient.request<HostDirListing>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/files?${params.toString()}`,
    { method: 'GET', signal },
  );
}

export async function readHostFileContent(
  nodeId: string,
  path: string,
  signal?: AbortSignal,
): Promise<ApiEnvelope<HostFileContentResponse>> {
  const params = new URLSearchParams({ path: normalizeHostPath(path) });
  return apiClient.request<HostFileContentResponse>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/files/content?${params.toString()}`,
    { method: 'GET', signal },
  );
}

export async function writeHostFileContent(
  nodeId: string,
  req: WriteHostFileContentRequest,
  opts?: { stepUpToken?: string; approvalRequestId?: string; signal?: AbortSignal },
): Promise<ApiEnvelope<HostFileWriteResult>> {
  const body: WriteHostFileContentRequest = {
    path: normalizeHostPath(req.path),
    content_utf8: req.content_utf8,
    create_backup: Boolean(req.create_backup),
    ...(req.expected_sha256 ? { expected_sha256: req.expected_sha256 } : {}),
    ...(Number.isInteger(req.mode) ? { mode: req.mode } : {}),
  };
  return apiClient.request<HostFileWriteResult>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/files/content`,
    {
      method: 'PUT',
      body: JSON.stringify(body),
      signal: opts?.signal,
      stepUpToken: opts?.stepUpToken,
      approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
      stepUpAction: ACTION_HOST_FILE_MUTATE,
      stepUpTargetId: nodeId,
      stepUpSummary: `Save Host File (${body.path})`,
    },
  );
}

export async function createHostDir(
  nodeId: string,
  req: CreateHostDirRequest,
  opts?: { stepUpToken?: string; approvalRequestId?: string; signal?: AbortSignal },
): Promise<ApiEnvelope<CreateHostDirResponse>> {
  const body: CreateHostDirRequest = {
    path: normalizeHostPath(req.path),
    ...(Number.isInteger(req.mode) ? { mode: req.mode } : {}),
  };
  return apiClient.request<CreateHostDirResponse>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/files/mkdir`,
    {
      method: 'POST',
      body: JSON.stringify(body),
      signal: opts?.signal,
      stepUpToken: opts?.stepUpToken,
      approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
      stepUpAction: ACTION_HOST_FILE_MUTATE,
      stepUpTargetId: nodeId,
      stepUpSummary: `Create Folder (${body.path})`,
    },
  );
}

export async function deleteHostPath(
  nodeId: string,
  path: string,
  recursive = false,
  opts?: { stepUpToken?: string; approvalRequestId?: string; signal?: AbortSignal },
): Promise<ApiEnvelope<DeleteHostPathResponse>> {
  const norm = normalizeHostPath(path);
  const params = new URLSearchParams({ path: norm, recursive: String(Boolean(recursive)) });
  return apiClient.request<DeleteHostPathResponse>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/files?${params.toString()}`,
    {
      method: 'DELETE',
      signal: opts?.signal,
      stepUpToken: opts?.stepUpToken,
      approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
      stepUpAction: ACTION_HOST_FILE_MUTATE,
      stepUpTargetId: nodeId,
      stepUpSummary: `Delete Host Path (${norm})`,
    },
  );
}

export async function downloadHostFile(
  nodeId: string,
  path: string,
  signal?: AbortSignal,
): Promise<BlobDownloadResult> {
  const params = new URLSearchParams({ path: normalizeHostPath(path) });
  return apiClient.requestBlob(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/files/download?${params.toString()}`,
    { method: 'GET', signal },
  );
}

export async function uploadHostFile(
  nodeId: string,
  path: string,
  body: Blob | ArrayBuffer | Uint8Array,
  opts?: {
    createBackup?: boolean;
    mode?: number | null;
    expectedSha256?: string | null;
    stepUpToken?: string;
    approvalRequestId?: string;
    signal?: AbortSignal;
  },
): Promise<ApiEnvelope<HostFileWriteResult>> {
  const norm = normalizeHostPath(path);
  const params = new URLSearchParams({
    path: norm,
    create_backup: String(Boolean(opts?.createBackup)),
  });
  if (Number.isInteger(opts?.mode)) params.set('mode', String(opts?.mode));
  if (opts?.expectedSha256?.trim()) params.set('expected_sha256', opts.expectedSha256.trim());
  const requestBody: BodyInit =
    body instanceof Uint8Array
      ? (() => {
          const copy = new Uint8Array(body.byteLength);
          copy.set(body);
          return copy.buffer;
        })()
      : body;
  return apiClient.request<HostFileWriteResult>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/files/upload?${params.toString()}`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: requestBody,
      signal: opts?.signal,
      stepUpToken: opts?.stepUpToken,
      approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
      stepUpAction: ACTION_HOST_FILE_MUTATE,
      stepUpTargetId: nodeId,
      stepUpSummary: `Upload File (${norm})`,
    },
  );
}
