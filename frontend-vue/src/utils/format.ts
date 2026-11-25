export function formatGiB(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes) || bytes < 0) {
    return '--';
  }
  return (bytes / 1024 ** 3).toFixed(1);
}

export function formatMemoryPair(
  usedBytes: number | null | undefined,
  totalBytes: number | null | undefined,
): string {
  if (
    usedBytes === null ||
    usedBytes === undefined ||
    totalBytes === null ||
    totalBytes === undefined ||
    !Number.isFinite(usedBytes) ||
    !Number.isFinite(totalBytes) ||
    totalBytes <= 0
  ) {
    return '--';
  }
  return `${formatGiB(usedBytes)} / ${formatGiB(totalBytes)} GiB`;
}

export function computeRatioPct(
  used: number | null | undefined,
  total: number | null | undefined,
): number | null {
  if (
    used === null ||
    used === undefined ||
    total === null ||
    total === undefined ||
    !Number.isFinite(used) ||
    !Number.isFinite(total) ||
    total <= 0 ||
    used < 0
  ) {
    return null;
  }
  return Math.min(100, Math.max(0, (used / total) * 100));
}

export function formatPct(
  pct: number | null | undefined,
  minDecimals = 1,
  maxDecimals = minDecimals,
): string {
  if (pct === null || pct === undefined || !Number.isFinite(pct)) {
    return '--';
  }
  return `${pct.toLocaleString('en-US', {
    minimumFractionDigits: minDecimals,
    maximumFractionDigits: Math.max(minDecimals, maxDecimals),
    useGrouping: false,
  })}%`;
}

export function formatRttMs(rttMs: number | null | undefined): string {
  if (rttMs === null || rttMs === undefined || !Number.isFinite(rttMs)) {
    return '--';
  }
  return `${Math.round(rttMs)} ms`;
}

export function formatRateBytes(bytesPerSec: number | null | undefined): string {
  if (bytesPerSec === null || bytesPerSec === undefined || !Number.isFinite(bytesPerSec)) {
    return '--';
  }
  if (bytesPerSec >= 1024 * 1024) {
    return `${(bytesPerSec / (1024 * 1024)).toFixed(1)} MiB/s`;
  }
  if (bytesPerSec >= 1024) {
    return `${(bytesPerSec / 1024).toFixed(1)} KiB/s`;
  }
  return `${Math.round(bytesPerSec)} B/s`;
}

function formatDurationUnit(secs: number): string {
  if (secs < 60) return `${secs}s`;
  const mins = Math.floor(secs / 60);
  if (mins < 60) return `${mins}m`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h`;
  return `${Math.floor(hours / 24)}d`;
}

export function formatRelativeTime(iso: string | null | undefined): string {
  if (!iso) return '--';
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return '--';
  const now = Date.now();
  if (ms > now) {
    const futureSecs = Math.max(1, Math.ceil((ms - now) / 1000));
    return `in ${formatDurationUnit(futureSecs)}`;
  }
  const pastSecs = Math.max(0, Math.floor((now - ms) / 1000));
  return `${formatDurationUnit(pastSecs)} ago`;
}

export function formatTimeHms(iso: string | null | undefined): string {
  if (!iso) return '--:--:--';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '--:--:--';
  return d.toTimeString().slice(0, 8);
}

export function formatLogTimestamp(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  const ss = String(d.getSeconds()).padStart(2, '0');
  const ms = String(d.getMilliseconds()).padStart(3, '0');
  return `${hh}:${mm}:${ss}.${ms}`;
}

export function buildWsUrl(pathAndQuery: string): string {
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${proto}//${window.location.host}${pathAndQuery}`;
}

export function utf8ToBase64(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let bin = '';
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

export function base64ToUtf8(b64: string): string {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    bytes[i] = bin.charCodeAt(i);
  }
  return new TextDecoder().decode(bytes);
}

export function runtimeBadgeClass(runtimeKind: string): string {
  const norm = runtimeKind.trim().toLowerCase();
  if (norm === 'kubernetes' || norm === 'k8s') return 'badge-k8s';
  if (norm === 'docker' || norm === 'docker_swarm' || norm === 'swarm') return 'badge-docker';
  if (norm === 'bare_metal') return 'badge-agent';
  return 'badge-neutral';
}

export function runtimeLabel(runtimeKind: string): string {
  switch (runtimeKind.trim().toLowerCase()) {
    case 'bare_metal':
      return 'Linux';
    case 'docker':
      return 'Docker';
    case 'docker_swarm':
    case 'swarm':
      return 'Swarm';
    case 'kubernetes':
    case 'k8s':
      return 'K8s';
    default:
      return runtimeKind;
  }
}

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes) || bytes < 0) {
    return '--';
  }
  if (bytes >= 1024 ** 3) return `${(bytes / 1024 ** 3).toFixed(2)} GiB`;
  if (bytes >= 1024 ** 2) return `${(bytes / 1024 ** 2).toFixed(1)} MiB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${Math.round(bytes)} B`;
}

export function formatUtcTimestamp(iso: string | null | undefined): string {
  if (!iso) return '--';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return `${d.toISOString().slice(0, 19).replace('T', ' ')} UTC`;
}

export function truncateDigest(hash: string | null | undefined, length = 12): string {
  if (!hash) return '--';
  return hash.length <= length ? hash : `${hash.slice(0, length)}...`;
}

export function isAbortError(err: unknown): boolean {
  return Boolean(err && typeof err === 'object' && (err as { name?: string }).name === 'AbortError');
}
