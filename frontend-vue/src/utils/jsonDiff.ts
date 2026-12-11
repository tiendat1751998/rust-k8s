export const DIFF_KIND = {
  ADDED: 'added',
  REMOVED: 'removed',
  CHANGED: 'changed',
  UNCHANGED: 'unchanged',
} as const;
export type DiffKind = (typeof DIFF_KIND)[keyof typeof DIFF_KIND];

export const AUDIT_DIFF_SOURCE = {
  BEFORE_AFTER: 'before_after',
  CHANGES: 'changes',
  NONE: 'none',
} as const;
export type AuditDiffSource = (typeof AUDIT_DIFF_SOURCE)[keyof typeof AUDIT_DIFF_SOURCE];

export const MAX_DIFF_DEPTH = 16;
export const DEFAULT_MAX_DIFF_ENTRIES = 1_000;
const MAX_FORMATTED_VALUE_LEN = 320;
const REDACTED_MARKER = '[REDACTED]';

const SAFE_METADATA_KEY_RE = /^(?:has_password|password_changed|password_key_version|.*_masked|.*_configured|.*_count)$/i;
const SENSITIVE_KEY_RE =
  /(?:^|_)(?:password|passwd|secret|token|api_?key|private_?key|signing_?secret|bot_?token|webhook_?secret|webhook_?url|smtp_?password|authorization|cookie|credential|dsn)(?:$|_)/i;

export interface JsonDiffEntry {
  path: string;
  kind: DiffKind;
  beforeText: string;
  afterText: string;
  redacted: boolean;
  depth: number;
}

export interface JsonDiffSummary {
  entries: JsonDiffEntry[];
  added: number;
  removed: number;
  changed: number;
  unchanged: number;
  truncated: boolean;
}

export interface JsonDiffOptions {
  maxDepth?: number;
  maxEntries?: number;
}

export interface AuditBeforeAfterExtraction {
  hasDiff: boolean;
  before: unknown;
  after: unknown;
  source: AuditDiffSource;
}

function isPlainObject(val: unknown): val is Record<string, unknown> {
  return Boolean(val && typeof val === 'object' && !Array.isArray(val));
}

export function isSensitiveKeyName(key: string): boolean {
  const clean = key.trim();
  if (!clean || SAFE_METADATA_KEY_RE.test(clean)) return false;
  return SENSITIVE_KEY_RE.test(clean);
}

function extractLeafKey(path: string): string {
  const withoutIndex = path.replace(/\[\d+\]$/g, '');
  const dotIdx = withoutIndex.lastIndexOf('.');
  return dotIdx >= 0 ? withoutIndex.slice(dotIdx + 1) : withoutIndex;
}

export function isRedactedPlaceholder(val: unknown): boolean {
  if (typeof val !== 'string') return false;
  const trimmed = val.trim();
  return trimmed === REDACTED_MARKER || trimmed === '[CONFIGURED]' || trimmed.startsWith('****');
}

export function sanitizeForDisplay(value: unknown, keyHint = '', depth = 0): unknown {
  if (keyHint && isSensitiveKeyName(keyHint)) {
    return value === null || value === undefined ? value : REDACTED_MARKER;
  }
  if (depth >= MAX_DIFF_DEPTH) return '[max-depth]';
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeForDisplay(item, '', depth + 1));
  }
  if (isPlainObject(value)) {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value).sort()) {
      out[key] = sanitizeForDisplay(value[key], key, depth + 1);
    }
    return out;
  }
  return value;
}

export function formatDiffValue(value: unknown, forceRedacted = false): string {
  if (value === undefined) return '';
  if (forceRedacted) {
    return value === null ? 'null' : REDACTED_MARKER;
  }
  if (value === null) return 'null';
  if (typeof value === 'string') {
    if (isRedactedPlaceholder(value)) return REDACTED_MARKER;
    const jsonStr = JSON.stringify(value);
    return jsonStr.length > MAX_FORMATTED_VALUE_LEN
      ? `${jsonStr.slice(0, MAX_FORMATTED_VALUE_LEN - 1)}…"`
      : jsonStr;
  }
  if (typeof value === 'number' || typeof value === 'boolean') {
    return String(value);
  }
  try {
    const sanitized = sanitizeForDisplay(value);
    const jsonStr = JSON.stringify(sanitized);
    if (!jsonStr) return String(value);
    return jsonStr.length > MAX_FORMATTED_VALUE_LEN
      ? `${jsonStr.slice(0, MAX_FORMATTED_VALUE_LEN - 1)}…`
      : jsonStr;
  } catch {
    return '[unserializable]';
  }
}

function stableDeepEqual(a: unknown, b: unknown, depth = 0): boolean {
  if (Object.is(a, b)) return true;
  if (depth >= MAX_DIFF_DEPTH) {
    try {
      return JSON.stringify(a) === JSON.stringify(b);
    } catch {
      return false;
    }
  }
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i += 1) {
      if (!stableDeepEqual(a[i], b[i], depth + 1)) return false;
    }
    return true;
  }
  if (isPlainObject(a) && isPlainObject(b)) {
    const keysA = Object.keys(a);
    const keysB = Object.keys(b);
    if (keysA.length !== keysB.length) return false;
    for (const k of keysA) {
      if (!Object.prototype.hasOwnProperty.call(b, k)) return false;
      if (!stableDeepEqual(a[k], b[k], depth + 1)) return false;
    }
    return true;
  }
  return false;
}

export function computeJsonDiff(
  before: unknown,
  after: unknown,
  options: JsonDiffOptions = {},
): JsonDiffSummary {
  const maxDepth = Math.max(1, Math.min(MAX_DIFF_DEPTH, options.maxDepth ?? MAX_DIFF_DEPTH));
  const maxEntries = Math.max(1, Math.min(DEFAULT_MAX_DIFF_ENTRIES, options.maxEntries ?? DEFAULT_MAX_DIFF_ENTRIES));
  const entries: JsonDiffEntry[] = [];
  const counts = { added: 0, removed: 0, changed: 0, unchanged: 0 };
  let truncated = false;

  const pushEntry = (
    path: string,
    kind: DiffKind,
    bVal: unknown,
    aVal: unknown,
    depth: number,
  ): boolean => {
    if (entries.length >= maxEntries) {
      truncated = true;
      return false;
    }
    const sensitive = isSensitiveKeyName(extractLeafKey(path));
    const beforeRedacted = sensitive || isRedactedPlaceholder(bVal);
    const afterRedacted = sensitive || isRedactedPlaceholder(aVal);
    entries.push({
      path: path || '(root)',
      kind,
      beforeText: kind === DIFF_KIND.ADDED ? '' : formatDiffValue(bVal, beforeRedacted),
      afterText: kind === DIFF_KIND.REMOVED ? '' : formatDiffValue(aVal, afterRedacted),
      redacted: beforeRedacted || afterRedacted,
      depth,
    });
    if (kind === DIFF_KIND.ADDED) counts.added += 1;
    else if (kind === DIFF_KIND.REMOVED) counts.removed += 1;
    else if (kind === DIFF_KIND.CHANGED) counts.changed += 1;
    else counts.unchanged += 1;
    return true;
  };

  const walk = (path: string, bVal: unknown, aVal: unknown, depth: number): void => {
    if (truncated) return;

    if (bVal === undefined && aVal === undefined) {
      pushEntry(path, DIFF_KIND.UNCHANGED, null, null, depth);
      return;
    }
    if (bVal === undefined) {
      pushEntry(path, DIFF_KIND.ADDED, undefined, aVal, depth);
      return;
    }
    if (aVal === undefined) {
      pushEntry(path, DIFF_KIND.REMOVED, bVal, undefined, depth);
      return;
    }

    const leafSensitive = path ? isSensitiveKeyName(extractLeafKey(path)) : false;
    if (leafSensitive) {
      const same = stableDeepEqual(bVal, aVal, depth);
      pushEntry(path, same ? DIFF_KIND.UNCHANGED : DIFF_KIND.CHANGED, bVal, aVal, depth);
      return;
    }

    if (depth >= maxDepth) {
      const same = stableDeepEqual(bVal, aVal, 0);
      pushEntry(path, same ? DIFF_KIND.UNCHANGED : DIFF_KIND.CHANGED, bVal, aVal, depth);
      return;
    }

    if (Array.isArray(bVal) && Array.isArray(aVal)) {
      const maxLen = Math.max(bVal.length, aVal.length);
      if (maxLen === 0) {
        pushEntry(path, DIFF_KIND.UNCHANGED, bVal, aVal, depth);
        return;
      }
      for (let i = 0; i < maxLen; i += 1) {
        if (truncated) return;
        const childPath = path ? `${path}[${i}]` : `[${i}]`;
        const bItem = i < bVal.length ? bVal[i] : undefined;
        const aItem = i < aVal.length ? aVal[i] : undefined;
        walk(childPath, bItem, aItem, depth + 1);
      }
      return;
    }

    if (isPlainObject(bVal) && isPlainObject(aVal)) {
      const keys = Array.from(new Set([...Object.keys(bVal), ...Object.keys(aVal)])).sort();
      if (keys.length === 0) {
        pushEntry(path, DIFF_KIND.UNCHANGED, bVal, aVal, depth);
        return;
      }
      for (const k of keys) {
        if (truncated) return;
        const childPath = path ? `${path}.${k}` : k;
        const hasB = Object.prototype.hasOwnProperty.call(bVal, k);
        const hasA = Object.prototype.hasOwnProperty.call(aVal, k);
        walk(childPath, hasB ? bVal[k] : undefined, hasA ? aVal[k] : undefined, depth + 1);
      }
      return;
    }

    const same = Object.is(bVal, aVal);
    pushEntry(path, same ? DIFF_KIND.UNCHANGED : DIFF_KIND.CHANGED, bVal, aVal, depth);
  };

  walk('', before, after, 0);
  return {
    entries,
    added: counts.added,
    removed: counts.removed,
    changed: counts.changed,
    unchanged: counts.unchanged,
    truncated,
  };
}

export function extractAuditBeforeAfter(
  metadata: Record<string, unknown> | null | undefined,
): AuditBeforeAfterExtraction {
  if (!isPlainObject(metadata)) {
    return { hasDiff: false, before: undefined, after: undefined, source: AUDIT_DIFF_SOURCE.NONE };
  }

  const pairs: readonly [string, string][] = [
    ['before', 'after'],
    ['previous', 'next'],
    ['old', 'new'],
  ];
  for (const [bKey, aKey] of pairs) {
    const hasB = Object.prototype.hasOwnProperty.call(metadata, bKey);
    const hasA = Object.prototype.hasOwnProperty.call(metadata, aKey);
    if (hasB || hasA) {
      return {
        hasDiff: true,
        before: hasB ? metadata[bKey] : undefined,
        after: hasA ? metadata[aKey] : undefined,
        source: AUDIT_DIFF_SOURCE.BEFORE_AFTER,
      };
    }
  }

  if (isPlainObject(metadata.changes)) {
    const beforeObj: Record<string, unknown> = {};
    const afterObj: Record<string, unknown> = {};
    let found = false;
    for (const [field, entry] of Object.entries(metadata.changes)) {
      if (!isPlainObject(entry)) continue;
      if ('before' in entry || 'after' in entry) {
        if ('before' in entry) beforeObj[field] = entry.before;
        if ('after' in entry) afterObj[field] = entry.after;
        found = true;
      } else if ('old' in entry || 'new' in entry) {
        if ('old' in entry) beforeObj[field] = entry.old;
        if ('new' in entry) afterObj[field] = entry.new;
        found = true;
      }
    }
    if (found) {
      return {
        hasDiff: true,
        before: beforeObj,
        after: afterObj,
        source: AUDIT_DIFF_SOURCE.CHANGES,
      };
    }
  }

  return { hasDiff: false, before: undefined, after: undefined, source: AUDIT_DIFF_SOURCE.NONE };
}
