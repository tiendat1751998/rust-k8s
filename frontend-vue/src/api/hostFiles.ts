import { apiClient, type ApiEnvelope, type BlobDownloadResult } from '@/api/client';

export const MAX_HOST_FILE_EDIT_BYTES = 2 * 1024 * 1024;
export const MAX_HOST_FILE_TRANSFER_BYTES = 16 * 1024 * 1024;
export const HOST_FILE_CHUNK_BYTES = 512 * 1024;
export const MAX_HOST_FILE_PATH_LEN = 4096;
export const HOST_CHMOD_MIN_MODE = 0o0600;
export const HOST_CHMOD_MAX_MODE = 0o0775;
export const HOST_CHMOD_FORBIDDEN_MASK = 0o7002;
export const DEFAULT_HOST_SEARCH_DEPTH = 8;
export const MAX_HOST_SEARCH_DEPTH = 12;
export const DEFAULT_HOST_SEARCH_RESULTS = 100;
export const MAX_HOST_SEARCH_RESULTS = 200;
export const MAX_HOST_COMPRESS_SOURCES = 64;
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

export interface HostFileChunkResponse {
  path: string;
  offset: number;
  data_b64?: string | null;
  content_utf8?: string | null;
  bytes_read: number;
  total_size: number;
  sha256: string;
  is_binary: boolean;
  eof: boolean;
  mode: number;
  mode_octal: string;
}

export interface MoveHostPathRequest {
  src_path: string;
  dst_path: string;
  overwrite: boolean;
}

export interface MoveHostPathResult {
  src_path: string;
  dst_path: string;
  entry_kind: HostFileEntryKind;
}

export interface CopyHostPathRequest {
  src_path: string;
  dst_path: string;
  recursive: boolean;
  overwrite: boolean;
}

export interface CopyHostPathResult {
  src_path: string;
  dst_path: string;
  entries_copied: number;
  bytes_copied: number;
}

export interface ChmodHostPathRequest {
  path: string;
  mode: number;
}

export interface ChmodHostPathResult {
  path: string;
  mode: number;
  mode_octal: string;
}

export interface SearchHostFilesRequest {
  root_path: string;
  name_query?: string | null;
  content_query?: string | null;
  case_sensitive?: boolean;
  max_depth?: number;
  max_results?: number;
}

export interface HostFileSearchHit {
  path: string;
  name?: string;
  kind: HostFileEntryKind;
  size_bytes: number;
  line_number?: number | null;
  snippet?: string | null;
}

export interface HostFileSearchResult {
  root_path: string;
  hits: HostFileSearchHit[];
  visited_entries: number;
  truncated: boolean;
  timed_out: boolean;
  duration_ms: number;
}

export interface CompressHostPathsRequest {
  source_paths: string[];
  archive_path: string;
  overwrite: boolean;
}

export interface HostArchiveResult {
  archive_path: string;
  entries_archived: number;
  uncompressed_bytes: number;
  compressed_bytes: number;
  sha256: string;
}

export interface ExtractHostArchiveRequest {
  archive_path: string;
  destination_dir: string;
  overwrite: boolean;
}

export interface HostArchiveExtractedResult {
  archive_path: string;
  destination_dir: string;
  entries_extracted: number;
  bytes_extracted: number;
  skipped_existing: number;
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

export function formatOctalMode(mode: number): string {
  const normalized = Number.isInteger(mode) && mode >= 0 ? mode & 0o7777 : 0;
  return `0${normalized.toString(8).padStart(3, '0')}`;
}

export function validateChmodHostModeClient(mode: number): string | null {
  if (!Number.isInteger(mode) || mode < 0 || mode > 0o7777) {
    return 'Permission mode must be a valid octal value between 0600 and 0775.';
  }
  if ((mode & HOST_CHMOD_FORBIDDEN_MASK) !== 0) {
    return 'Special bits (setuid/setgid/sticky) and world-writable permissions (e.g. 0777) are forbidden.';
  }
  if (mode < HOST_CHMOD_MIN_MODE || mode > HOST_CHMOD_MAX_MODE) {
    return 'Permission mode must be within 0600..0775 (owner must retain read/write).';
  }
  return null;
}

export function isSupportedArchivePath(path: string): boolean {
  const lower = path.trim().toLowerCase();
  return lower.endsWith('.tar.gz') || lower.endsWith('.tgz');
}

export function decodeHostFileChunkUtf8(chunk: HostFileChunkResponse): string {
  if (typeof chunk.content_utf8 === 'string') {
    return chunk.content_utf8;
  }
  const b64 = chunk.data_b64?.trim();
  if (!b64) return '';
  try {
    const binary = globalThis.atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    let start = 0;
    if (chunk.offset > 0) {
      const maxSkip = Math.min(3, bytes.length);
      while (start < maxSkip && (bytes[start] & 0xc0) === 0x80) {
        start += 1;
      }
    }
    return new TextDecoder('utf-8', { fatal: false }).decode(
      start > 0 ? bytes.subarray(start) : bytes,
    );
  } catch {
    return '';
  }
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

export function buildHostFileMoveApprovalPayload(
  nodeId: string,
  req: MoveHostPathRequest,
): Record<string, unknown> {
  return {
    op: 'move',
    node_id: nodeId,
    src_path: normalizeHostPath(req.src_path),
    dst_path: normalizeHostPath(req.dst_path),
    overwrite: Boolean(req.overwrite),
  };
}

export function buildHostFileCopyApprovalPayload(
  nodeId: string,
  req: CopyHostPathRequest,
): Record<string, unknown> {
  return {
    op: 'copy',
    node_id: nodeId,
    src_path: normalizeHostPath(req.src_path),
    dst_path: normalizeHostPath(req.dst_path),
    recursive: Boolean(req.recursive),
    overwrite: Boolean(req.overwrite),
  };
}

export function buildHostFileChmodApprovalPayload(
  nodeId: string,
  req: ChmodHostPathRequest,
): Record<string, unknown> {
  return {
    op: 'chmod',
    node_id: nodeId,
    path: normalizeHostPath(req.path),
    mode: req.mode,
  };
}

export function buildHostFileCompressApprovalPayload(
  nodeId: string,
  req: CompressHostPathsRequest,
): Record<string, unknown> {
  return {
    op: 'compress',
    node_id: nodeId,
    source_paths: req.source_paths.map((p) => normalizeHostPath(p)),
    archive_path: normalizeHostPath(req.archive_path),
    overwrite: Boolean(req.overwrite),
  };
}

export function buildHostFileExtractApprovalPayload(
  nodeId: string,
  req: ExtractHostArchiveRequest,
): Record<string, unknown> {
  return {
    op: 'extract',
    node_id: nodeId,
    archive_path: normalizeHostPath(req.archive_path),
    destination_dir: normalizeHostPath(req.destination_dir),
    overwrite: Boolean(req.overwrite),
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

export async function readHostFileChunk(
  nodeId: string,
  path: string,
  opts?: {
    offset?: number;
    length?: number;
    fromEnd?: boolean;
    signal?: AbortSignal;
  },
): Promise<ApiEnvelope<HostFileChunkResponse>> {
  const params = new URLSearchParams({ path: normalizeHostPath(path) });
  if (typeof opts?.offset === 'number' && Number.isFinite(opts.offset) && opts.offset >= 0) {
    params.set('offset', String(Math.floor(opts.offset)));
  } else if (opts?.fromEnd) {
    params.set('offset', '0');
  }
  const length =
    typeof opts?.length === 'number' && Number.isFinite(opts.length) && opts.length > 0
      ? Math.min(HOST_FILE_CHUNK_BYTES, Math.floor(opts.length))
      : HOST_FILE_CHUNK_BYTES;
  params.set('length', String(length));
  if (opts?.fromEnd) {
    params.set('from_end', 'true');
  }
  return apiClient.request<HostFileChunkResponse>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/files/read?${params.toString()}`,
    { method: 'GET', signal: opts?.signal },
  );
}

export async function moveHostPath(
  nodeId: string,
  req: MoveHostPathRequest,
  opts?: { stepUpToken?: string; approvalRequestId?: string; signal?: AbortSignal },
): Promise<ApiEnvelope<MoveHostPathResult>> {
  const body: MoveHostPathRequest = {
    src_path: normalizeHostPath(req.src_path),
    dst_path: normalizeHostPath(req.dst_path),
    overwrite: Boolean(req.overwrite),
  };
  return apiClient.request<MoveHostPathResult>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/files/move`,
    {
      method: 'POST',
      body: JSON.stringify(body),
      signal: opts?.signal,
      stepUpToken: opts?.stepUpToken,
      approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
      stepUpAction: ACTION_HOST_FILE_MUTATE,
      stepUpTargetId: nodeId,
      stepUpSummary: `Move Path (${body.src_path} -> ${body.dst_path})`,
    },
  );
}

export async function copyHostPath(
  nodeId: string,
  req: CopyHostPathRequest,
  opts?: { stepUpToken?: string; approvalRequestId?: string; signal?: AbortSignal },
): Promise<ApiEnvelope<CopyHostPathResult>> {
  const body: CopyHostPathRequest = {
    src_path: normalizeHostPath(req.src_path),
    dst_path: normalizeHostPath(req.dst_path),
    recursive: Boolean(req.recursive),
    overwrite: Boolean(req.overwrite),
  };
  return apiClient.request<CopyHostPathResult>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/files/copy`,
    {
      method: 'POST',
      body: JSON.stringify(body),
      signal: opts?.signal,
      stepUpToken: opts?.stepUpToken,
      approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
      stepUpAction: ACTION_HOST_FILE_MUTATE,
      stepUpTargetId: nodeId,
      stepUpSummary: `Copy Path (${body.src_path} -> ${body.dst_path})`,
    },
  );
}

export async function chmodHostPath(
  nodeId: string,
  req: ChmodHostPathRequest,
  opts?: { stepUpToken?: string; approvalRequestId?: string; signal?: AbortSignal },
): Promise<ApiEnvelope<ChmodHostPathResult>> {
  const body: ChmodHostPathRequest = {
    path: normalizeHostPath(req.path),
    mode: req.mode,
  };
  return apiClient.request<ChmodHostPathResult>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/files/chmod`,
    {
      method: 'POST',
      body: JSON.stringify(body),
      signal: opts?.signal,
      stepUpToken: opts?.stepUpToken,
      approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
      stepUpAction: ACTION_HOST_FILE_MUTATE,
      stepUpTargetId: nodeId,
      stepUpSummary: `Chmod ${formatOctalMode(body.mode)} (${body.path})`,
    },
  );
}

export async function searchHostFiles(
  nodeId: string,
  req: SearchHostFilesRequest,
  signal?: AbortSignal,
): Promise<ApiEnvelope<HostFileSearchResult>> {
  const body: SearchHostFilesRequest = {
    root_path: normalizeHostPath(req.root_path),
    ...(req.name_query?.trim() ? { name_query: req.name_query.trim() } : {}),
    ...(req.content_query?.trim() ? { content_query: req.content_query.trim() } : {}),
    case_sensitive: Boolean(req.case_sensitive),
    max_depth: Math.max(1, Math.min(MAX_HOST_SEARCH_DEPTH, req.max_depth ?? DEFAULT_HOST_SEARCH_DEPTH)),
    max_results: Math.max(
      1,
      Math.min(MAX_HOST_SEARCH_RESULTS, req.max_results ?? DEFAULT_HOST_SEARCH_RESULTS),
    ),
  };
  return apiClient.request<HostFileSearchResult>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/files/search`,
    {
      method: 'POST',
      body: JSON.stringify(body),
      signal,
    },
  );
}

export async function compressHostPaths(
  nodeId: string,
  req: CompressHostPathsRequest,
  opts?: { stepUpToken?: string; approvalRequestId?: string; signal?: AbortSignal },
): Promise<ApiEnvelope<HostArchiveResult>> {
  const body: CompressHostPathsRequest = {
    source_paths: req.source_paths.slice(0, MAX_HOST_COMPRESS_SOURCES).map((p) => normalizeHostPath(p)),
    archive_path: normalizeHostPath(req.archive_path),
    overwrite: Boolean(req.overwrite),
  };
  return apiClient.request<HostArchiveResult>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/files/compress`,
    {
      method: 'POST',
      body: JSON.stringify(body),
      signal: opts?.signal,
      stepUpToken: opts?.stepUpToken,
      approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
      stepUpAction: ACTION_HOST_FILE_MUTATE,
      stepUpTargetId: nodeId,
      stepUpSummary: `Compress Archive (${body.archive_path})`,
    },
  );
}

export async function extractHostArchive(
  nodeId: string,
  req: ExtractHostArchiveRequest,
  opts?: { stepUpToken?: string; approvalRequestId?: string; signal?: AbortSignal },
): Promise<ApiEnvelope<HostArchiveExtractedResult>> {
  const body: ExtractHostArchiveRequest = {
    archive_path: normalizeHostPath(req.archive_path),
    destination_dir: normalizeHostPath(req.destination_dir),
    overwrite: Boolean(req.overwrite),
  };
  return apiClient.request<HostArchiveExtractedResult>(
    `/api/v1/hosts/${encodeURIComponent(nodeId)}/files/extract`,
    {
      method: 'POST',
      body: JSON.stringify(body),
      signal: opts?.signal,
      stepUpToken: opts?.stepUpToken,
      approvalRequestId: opts?.approvalRequestId?.trim() || undefined,
      stepUpAction: ACTION_HOST_FILE_MUTATE,
      stepUpTargetId: nodeId,
      stepUpSummary: `Extract Archive (${body.archive_path})`,
    },
  );
}
