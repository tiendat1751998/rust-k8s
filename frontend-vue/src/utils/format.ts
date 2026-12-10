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
  if (bytesPerSec >= 1024 ** 3) {
    return `${(bytesPerSec / 1024 ** 3).toFixed(2)} GiB/s`;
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

const FUTURE_CLOCK_SKEW_TOLERANCE_MS = 60_000;

export function formatRelativeTime(iso: string | null | undefined): string {
  if (!iso) return '--';
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return '--';
  const now = Date.now();
  const deltaMs = ms - now;
  if (deltaMs > 0) {
    if (deltaMs <= FUTURE_CLOCK_SKEW_TOLERANCE_MS) {
      return 'just now';
    }
    const futureSecs = Math.max(1, Math.ceil(deltaMs / 1000));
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

export function clusterKindLabel(kind: string): string {
  switch (kind.trim().toLowerCase()) {
    case 'kubernetes':
    case 'k8s':
      return 'Kubernetes';
    case 'docker_swarm':
    case 'swarm':
      return 'Swarm';
    default:
      return runtimeLabel(kind);
  }
}

export function workloadKindLabel(kind: string): string {
  switch (kind.trim().toLowerCase()) {
    case 'deployment':
      return 'Deployment';
    case 'pod':
      return 'Pod';
    case 'statefulset':
    case 'stateful_set':
      return 'StatefulSet';
    case 'daemonset':
    case 'daemon_set':
      return 'DaemonSet';
    case 'job':
      return 'Job';
    case 'cronjob':
    case 'cron_job':
      return 'CronJob';
    case 'service':
      return 'Service';
    case 'ingress':
      return 'Ingress';
    case 'pvc':
      return 'PVC';
    case 'configmap':
    case 'config_map':
      return 'ConfigMap';
    case 'namespace':
      return 'Namespace';
    case 'node':
      return 'Node';
    case 'event':
      return 'Event';
    case 'container':
      return 'Container';
    default:
      return capitalizeLabel(kind);
  }
}

export function capitalizeLabel(raw: string | null | undefined): string {
  if (!raw) return '--';
  const trimmed = raw.trim();
  if (!trimmed) return '--';
  return trimmed
    .split(/[_-]+/)
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1).toLowerCase())
    .join(' ');
}

export function triggerKindLabel(kind: string): string {
  switch (kind.trim().toLowerCase()) {
    case 'incident':
      return 'Incident';
    case 'node_offline':
      return 'Node Offline';
    case 'cron':
      return 'Cron';
    case 'manual':
      return 'Manual';
    case 'restore':
      return 'Restore';
    case 'pre_restore':
      return 'Pre-Restore';
    default:
      return capitalizeLabel(kind);
  }
}

export function playbookCommandLabel(kind: string): string {
  switch (kind.trim().toLowerCase()) {
    case 'restart_container':
      return 'Restart Container';
    case 'scale_swarm_service':
      return 'Scale Swarm Service';
    case 'run_backup':
      return 'Run Backup';
    case 'inspect_host':
      return 'Inspect Host';
    case 'read_journal':
      return 'Read Journal';
    case 'systemd_op':
      return 'Systemd Service Op';
    default:
      return capitalizeLabel(kind);
  }
}

export function backupDriverLabel(driver: string | null | undefined): string {
  if (!driver) return '--';
  switch (driver.trim().toLowerCase()) {
    case 'postgres':
      return 'PostgreSQL';
    case 'volume_dir':
      return 'Volume Dir';
    case 'mysql':
      return 'MySQL';
    case 'mongodb':
      return 'MongoDB';
    case 'valkey':
      return 'Valkey';
    default:
      return capitalizeLabel(driver);
  }
}

export function backupDestLabel(destKind: string | null | undefined): string {
  if (!destKind) return '--';
  switch (destKind.trim().toLowerCase()) {
    case 's3_worm':
      return 'S3 WORM';
    case 'local_nfs':
      return 'Local NFS';
    default:
      return capitalizeLabel(destKind);
  }
}

export function backupPhaseLabel(phase: string | null | undefined): string {
  if (!phase) return '--';
  switch (phase.trim().toLowerCase()) {
    case 'queued':
      return 'Queued';
    case 'preflight':
      return 'Preflight';
    case 'dumping':
      return 'Dumping';
    case 'encrypting':
      return 'Encrypting';
    case 'uploading':
      return 'Uploading';
    case 'verifying':
      return 'Verifying';
    case 'restoring':
      return 'Restoring';
    case 'swapping':
      return 'Swapping';
    case 'rolled_back':
      return 'Rolled Back';
    case 'completed':
      return 'Completed';
    case 'failed':
      return 'Failed';
    default:
      return capitalizeLabel(phase);
  }
}

export function backupStatusLabel(status: string | null | undefined): string {
  if (!status) return '--';
  switch (status.trim().toLowerCase()) {
    case 'queued':
      return 'Queued';
    case 'running':
      return 'Running';
    case 'succeeded':
      return 'Succeeded';
    case 'failed':
      return 'Failed';
    case 'archived':
      return 'Archived';
    default:
      return capitalizeLabel(status);
  }
}

export function alertMetricLabel(metric: string): string {
  switch (metric.trim().toLowerCase()) {
    case 'cpu_pct':
      return 'CPU %';
    case 'mem_pct':
      return 'Memory %';
    case 'disk_pct':
      return 'Disk %';
    case 'load_1m':
      return 'Load 1m';
    case 'node_offline':
      return 'Node Offline';
    default:
      return capitalizeLabel(metric);
  }
}

export function alertOperatorSymbol(op: string): string {
  switch (op.trim().toLowerCase()) {
    case 'gt':
      return '>';
    case 'gte':
      return '>=';
    case 'lt':
      return '<';
    case 'lte':
      return '<=';
    case 'eq':
      return '=';
    default:
      return op;
  }
}

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export interface ActorDisplay {
  text: string;
  title?: string;
  isShortBadge: boolean;
}

export function formatActorReference(
  actorId: string | null | undefined,
  currentUser?: { id?: string; email?: string } | null,
): ActorDisplay {
  if (!actorId || !actorId.trim()) {
    return { text: '--', isShortBadge: false };
  }
  const clean = actorId.trim();
  if (currentUser?.id && clean === currentUser.id && currentUser.email) {
    return {
      text: `${currentUser.email} (${clean.slice(0, 8)})`,
      title: clean,
      isShortBadge: false,
    };
  }
  if (UUID_REGEX.test(clean)) {
    return {
      text: `op:${clean.slice(0, 8)}`,
      title: clean,
      isShortBadge: true,
    };
  }
  return { text: clean, title: clean, isShortBadge: false };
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

export function clusterConnectionModeLabel(mode: string | null | undefined): string {
  switch ((mode ?? 'direct').trim().toLowerCase()) {
    case 'agent_tunnel':
      return 'Tunnel Relay';
    case 'direct':
      return 'Direct API';
    default:
      return capitalizeLabel(mode);
  }
}

export function clusterAuthModeLabel(mode: string | null | undefined): string {
  switch ((mode ?? 'kubeconfig').trim().toLowerCase()) {
    case 'in_cluster_sa':
      return 'In-Cluster SA';
    case 'eks_sts':
      return 'EKS STS';
    case 'kubeconfig':
      return 'Kubeconfig';
    default:
      return capitalizeLabel(mode);
  }
}

export function k8sDiffActionLabel(action: string | null | undefined): string {
  switch ((action ?? '').trim().toLowerCase()) {
    case 'create':
      return 'Create';
    case 'update':
    case 'configure':
      return 'Configure';
    case 'unchanged':
      return 'Unchanged';
    default:
      return capitalizeLabel(action);
  }
}

export function helmStatusLabel(status: string | null | undefined): string {
  if (!status) return '--';
  return capitalizeLabel(status);
}

export function helmStatusTone(
  status: string | null | undefined,
): 'online' | 'warning' | 'offline' | 'neutral' {
  const norm = (status ?? '').trim().toLowerCase();
  if (norm === 'deployed') return 'online';
  if (norm === 'failed') return 'offline';
  if (norm.startsWith('pending') || norm === 'uninstalling') return 'warning';
  return 'neutral';
}

export function formatDurationUs(us: number | null | undefined): string {
  if (us === null || us === undefined || !Number.isFinite(us) || us < 0) {
    return '--';
  }
  if (us < 1000) {
    return `${Math.round(us)} µs`;
  }
  if (us < 1_000_000) {
    return `${Number((us / 1000).toFixed(2))} ms`;
  }
  return `${Number((us / 1_000_000).toFixed(2))} s`;
}

export interface RedactedSegment {
  text: string;
  redacted: boolean;
}

export function splitRedactedSegments(line: string): RedactedSegment[] {
  if (!line.includes('[REDACTED]')) {
    return [{ text: line, redacted: false }];
  }
  const parts = line.split('[REDACTED]');
  const segments: RedactedSegment[] = [];
  parts.forEach((part, idx) => {
    if (part.length > 0) segments.push({ text: part, redacted: false });
    if (idx < parts.length - 1) segments.push({ text: '[REDACTED]', redacted: true });
  });
  return segments;
}

export function certSourceKindLabel(kind: string | null | undefined): string {
  switch ((kind ?? '').trim().toLowerCase()) {
    case 'node_cert':
      return 'Node mTLS';
    case 'cluster':
      return 'K8s Cluster';
    case 'endpoint':
      return 'HTTPS Endpoint';
    default:
      return capitalizeLabel(kind);
  }
}

export function certStatusLabel(status: string | null | undefined): string {
  switch ((status ?? '').trim().toLowerCase()) {
    case 'ok':
      return 'OK';
    case 'warning':
      return 'Warning';
    case 'critical':
      return 'Critical';
    case 'error':
      return 'Error';
    case 'unknown':
      return 'Unknown';
    default:
      return capitalizeLabel(status);
  }
}

export function certStatusTone(
  status: string | null | undefined,
): 'online' | 'warning' | 'offline' | 'neutral' {
  switch ((status ?? '').trim().toLowerCase()) {
    case 'ok':
      return 'online';
    case 'warning':
      return 'warning';
    case 'critical':
    case 'error':
      return 'offline';
    default:
      return 'neutral';
  }
}

export function formatCertDaysRemaining(days: number | null | undefined): string {
  if (days === null || days === undefined || !Number.isFinite(days)) {
    return '--';
  }
  const rounded = Math.trunc(days);
  if (rounded < 0) return `Expired (${Math.abs(rounded)}d ago)`;
  if (rounded === 0) return 'Expires today';
  return `${rounded}d`;
}

export function driftStatusLabel(status: string | null | undefined): string {
  switch ((status ?? '').trim().toLowerCase()) {
    case 'in_sync':
      return 'In Sync';
    case 'drifted':
      return 'Drifted';
    case 'pending':
      return 'Pending';
    case 'error':
      return 'Error';
    default:
      return capitalizeLabel(status);
  }
}

export function driftStatusTone(
  status: string | null | undefined,
): 'online' | 'warning' | 'offline' | 'neutral' {
  switch ((status ?? '').trim().toLowerCase()) {
    case 'in_sync':
      return 'online';
    case 'drifted':
      return 'warning';
    case 'error':
      return 'offline';
    default:
      return 'neutral';
  }
}

export function driftTargetKindLabel(kind: string | null | undefined): string {
  switch ((kind ?? '').trim().toLowerCase()) {
    case 'node':
      return 'Node';
    case 'cluster':
      return 'Cluster';
    default:
      return capitalizeLabel(kind);
  }
}

export function formatChronoUtcRfc3339(input: string | Date): string {
  const d = input instanceof Date ? input : new Date(input);
  if (Number.isNaN(d.getTime())) {
    throw new Error('Invalid timestamp for RFC 3339 formatting.');
  }
  const iso = d.toISOString();
  return d.getUTCMilliseconds() === 0
    ? iso.replace(/\.000Z$/, '+00:00')
    : iso.replace(/Z$/, '+00:00');
}
