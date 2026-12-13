<script setup lang="ts">
import { computed, onBeforeUnmount, onUnmounted, ref, useId, watch } from 'vue';
import { APPROVAL_UUID_REGEX } from '@/api/approvals';
import {
  ACTION_DEPLOY_APP_MUTATE, ACTION_DEPLOY_APP_ROLLBACK, ACTION_DEPLOY_APP_TRIGGER,
  DEPLOY_POLL_INTERVAL_MS, DEPLOY_SLOT, DEPLOY_STREAM_PHASE,
  buildDeployAppRotateWebhookApprovalPayload, buildDeployEnvMutateApprovalPayload,
  buildDeployReleaseStreamUrl, buildDeployRollbackApprovalPayload, buildDeployTriggerApprovalPayload,
  buildDeployWebhookUrl, cancelDeployRelease, canRollbackDeployRelease, deleteDeployEnvVar,
  deployBuildKindLabel, deployStatusBadgeClass, getDeployApp, getDeployReleaseLog,
  isActiveDeployReleaseStatus, isPrivilegedDeployConfig, listDeployEnvVars, listDeployReleases,
  rollbackDeployRelease, rotateDeployWebhookSecret, triggerDeployApp, upsertDeployEnvVars,
  type DeployAppDto, type DeployEnvVarDto, type DeployReleaseDto, type DeployReleaseLogDto,
  type DeploySlot,
} from '@/api/deployApps';
import { CAPABILITY, RESOURCE_KIND, type PermissionTarget } from '@/api/iam';
import { SSE_STREAM_STATE, useSseStream } from '@/composables/useSseStream';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import LiveStreamTerminal from '@/components/common/LiveStreamTerminal.vue';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import DeployRuntimePanel from '@/components/automation/DeployRuntimePanel.vue';
import { capitalizeLabel, formatRelativeTime, isAbortError } from '@/utils/format';

const SUBTAB = {
  RELEASES: 'releases',
  RUNTIME: 'runtime',
  ENV: 'env',
  WEBHOOK: 'webhook',
} as const;
type SubTab = (typeof SUBTAB)[keyof typeof SUBTAB];

const PIPELINE_STEPS = [
  { key: DEPLOY_STREAM_PHASE.CLONE, label: 'Clone' },
  { key: DEPLOY_STREAM_PHASE.BUILD, label: 'Build' },
  { key: DEPLOY_STREAM_PHASE.HEALTHCHECK, label: 'Healthcheck' },
  { key: DEPLOY_STREAM_PHASE.PROXY_CUTOVER, label: 'Proxy Cutover' },
  { key: DEPLOY_STREAM_PHASE.DRAIN, label: 'Drain' },
  { key: DEPLOY_STREAM_PHASE.DONE, label: 'Done' },
] as const;

function normalizePhaseKey(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const lower = raw.trim().toLowerCase();
  if (lower === DEPLOY_STREAM_PHASE.SWAP) return DEPLOY_STREAM_PHASE.PROXY_CUTOVER;
  return lower;
}

const props = defineProps<{
  open: boolean;
  app: DeployAppDto | null;
  workspaceId: string;
  isAdmin: boolean;
  isOperatorOrHigher: boolean;
}>();

const emit = defineEmits<{
  close: [];
  updated: [app: DeployAppDto];
}>();

const auth = useAuthStore();
const appStore = useAppStore();
const uid = useId();
const envKeyId = `dep-env-key-${uid}`;
const envValId = `dep-env-val-${uid}`;

const activeSubTab = ref<SubTab>(SUBTAB.RELEASES);
const releases = ref<DeployReleaseDto[]>([]);
const envVars = ref<DeployEnvVarDto[]>([]);
const activeLog = ref<DeployReleaseLogDto | null>(null);
const selectedReleaseId = ref<string | null>(null);
const loadingReleases = ref(false);
const loadingLog = ref(false);
const loadingEnv = ref(false);
const deploying = ref(false);
const cancellingRelease = ref(false);
const rollingBackId = ref<string | null>(null);
const savingEnv = ref(false);
const deletingEnvKey = ref<string | null>(null);
const rotatingSecret = ref(false);
const streamingReleaseId = ref<string | null>(null);
const liveSlotOverride = ref<{ slot: DeploySlot; port: number | null } | null>(null);
const buildStream = useSseStream();

const errorMessage = ref<string | null>(null);
const actionNotice = ref<string | null>(null);

// Ephemeral inputs & secrets (strictly wiped on close/switch/unmount)
const triggerApprovalId = ref('');
const rollbackTarget = ref<DeployReleaseDto | null>(null);
const rollbackApprovalId = ref('');
const envKeyDraft = ref('');
const envValueDraft = ref('');
const envRevealValue = ref(false);
const envIsSecret = ref(true);
const envIsBuildArg = ref(false);
const envApprovalId = ref('');
const deleteEnvTarget = ref<string | null>(null);
const deleteEnvApprovalId = ref('');
const rotateApprovalId = ref('');
const rotatedSecretOnce = ref<string | null>(null);

let drawerEpoch = 0;
let pollTimer: ReturnType<typeof setInterval> | null = null;
let loadController: AbortController | null = null;
let pollController: AbortController | null = null;
let logController: AbortController | null = null;
let mutateController: AbortController | null = null;
let pollInFlight = false;
let awaitingStepUp = false;

const appTarget = computed<PermissionTarget | undefined>(() =>
  props.app
    ? {
        resourceKind: RESOURCE_KIND.DEPLOY_APP,
        resourceId: props.app.id,
        nodeId: props.app.node_id ?? null,
        clusterId: props.app.cluster_id ?? null,
      }
    : undefined,
);
const isPrivilegedApp = computed(() => (props.app ? isPrivilegedDeployConfig(props.app) : false));
const needsTriggerGov = computed(() => Boolean(props.app && (isPrivilegedApp.value || props.app.require_approval)));
const needsEnvGov = computed(() => Boolean(props.app && (isPrivilegedApp.value || props.app.require_approval)));
const canTriggerDeploy = computed(() =>
  Boolean(
    props.app &&
      auth.can(CAPABILITY.DEPLOY_TRIGGER, appTarget.value) &&
      (!isPrivilegedApp.value || props.isAdmin),
  ),
);
const canMutateEnv = computed(() =>
  Boolean(
    props.app &&
      auth.can(CAPABILITY.DEPLOY_WRITE, appTarget.value) &&
      (!needsEnvGov.value || props.isAdmin),
  ),
);
const canRotateWebhook = computed(() =>
  Boolean(props.app && props.isAdmin && auth.can(CAPABILITY.DEPLOY_WRITE, appTarget.value)),
);
const canManageRuntimeContainers = computed(() =>
  Boolean(
    props.app &&
      auth.can(
        CAPABILITY.DOCKER_WRITE,
        props.app.node_id
          ? {
              resourceKind: RESOURCE_KIND.NODE,
              resourceId: props.app.node_id,
              nodeId: props.app.node_id,
              clusterId: props.app.cluster_id ?? null,
            }
          : undefined,
      ),
  ),
);

const originUrl = computed(() =>
  typeof window !== 'undefined' && window.location?.origin ? window.location.origin : '',
);
const webhookFullUrl = computed(() =>
  props.app ? buildDeployWebhookUrl(originUrl.value, props.app.workspace_id || props.workspaceId, props.app.id) : '',
);

const hasActiveRelease = computed(() =>
  releases.value.some((r) => isActiveDeployReleaseStatus(r.status)),
);

const activeBuildRelease = computed<DeployReleaseDto | null>(() => {
  if (selectedReleaseId.value) {
    const sel = releases.value.find((r) => r.id === selectedReleaseId.value);
    if (sel && isActiveDeployReleaseStatus(sel.status)) return sel;
  }
  return releases.value.find((r) => isActiveDeployReleaseStatus(r.status)) ?? null;
});

const canCancelActiveBuild = computed(() =>
  Boolean(
    props.app &&
      canTriggerDeploy.value &&
      (activeBuildRelease.value || buildStream.isStreaming.value) &&
      !cancellingRelease.value,
  ),
);

const displayActiveSlot = computed<DeploySlot | null>(
  () => liveSlotOverride.value?.slot ?? props.app?.active_slot ?? null,
);
const displayActivePort = computed<number | null>(
  () => liveSlotOverride.value?.port ?? props.app?.active_upstream_port ?? null,
);

const showLiveStreamView = computed(
  () =>
    streamingReleaseId.value !== null &&
    streamingReleaseId.value === selectedReleaseId.value &&
    buildStream.state.value !== SSE_STREAM_STATE.IDLE &&
    buildStream.state.value !== SSE_STREAM_STATE.FALLBACK,
);

const reachedStepIndex = computed<number>(() => {
  if (buildStream.state.value === SSE_STREAM_STATE.DONE && buildStream.doneResult.value?.exit_code === 0) {
    return PIPELINE_STEPS.length - 1;
  }
  let maxIdx = -1;
  for (const p of buildStream.phases.value) {
    const norm = normalizePhaseKey(p.phase);
    const idx = PIPELINE_STEPS.findIndex((s) => s.key === norm);
    if (idx > maxIdx) maxIdx = idx;
  }
  return maxIdx;
});

function phasePillClass(idx: number): string {
  if (buildStream.state.value === SSE_STREAM_STATE.ERROR && idx === reachedStepIndex.value) {
    return 'badge-rose';
  }
  if (idx < reachedStepIndex.value || (idx === PIPELINE_STEPS.length - 1 && reachedStepIndex.value === idx)) {
    return 'badge-emerald';
  }
  if (idx === reachedStepIndex.value) {
    return 'badge-sky';
  }
  return 'badge-neutral';
}

const triggerApprovalPayload = computed<Record<string, unknown> | null>(() =>
  props.app && needsTriggerGov.value ? buildDeployTriggerApprovalPayload(props.app, props.app.branch, null, []) : null,
);
const rollbackApprovalPayload = computed<Record<string, unknown> | null>(() =>
  props.app && rollbackTarget.value ? buildDeployRollbackApprovalPayload(props.app, rollbackTarget.value) : null,
);
const envUpsertApprovalPayload = computed<Record<string, unknown> | null>(() =>
  props.app && needsEnvGov.value && envKeyDraft.value.trim()
    ? buildDeployEnvMutateApprovalPayload(props.app.id, [envKeyDraft.value.trim()], 'upsert')
    : null,
);
const deleteEnvApprovalPayload = computed<Record<string, unknown> | null>(() =>
  props.app && needsEnvGov.value && deleteEnvTarget.value
    ? buildDeployEnvMutateApprovalPayload(props.app.id, [deleteEnvTarget.value], 'delete')
    : null,
);
const rotateApprovalPayload = computed<Record<string, unknown> | null>(() =>
  props.app ? buildDeployAppRotateWebhookApprovalPayload(props.app.id) : null,
);

function isCurrent(epoch: number, appId: string | undefined, reqWs?: string): boolean {
  return epoch === drawerEpoch && props.open && props.app?.id === appId && (!reqWs || props.workspaceId === reqWs);
}

function hasAppSyncDelta(prev: DeployAppDto, next: DeployAppDto): boolean {
  return (
    prev.last_status !== next.last_status || prev.last_commit_sha !== next.last_commit_sha ||
    prev.last_deployed_at !== next.last_deployed_at || prev.active_release_id !== next.active_release_id ||
    prev.updated_at !== next.updated_at
  );
}

async function syncAppStatus(
  appId: string, myEpoch: number, reqWs: string, signal: AbortSignal, forceEmit: boolean,
): Promise<void> {
  try {
    const appRes = await getDeployApp(appId, signal);
    if (!isCurrent(myEpoch, appId, reqWs) || signal.aborted) return;
    const raw = appRes?.data;
    if (!raw || Array.isArray(raw) || raw.id !== appId) return;
    const { webhook_secret: _drop, ...sanitized } = raw;
    if (forceEmit || (props.app && hasAppSyncDelta(props.app, sanitized))) emit('updated', sanitized);
  } catch (err) {
    if (isAbortError(err) || signal.aborted || !isCurrent(myEpoch, appId, reqWs)) return;
    console.warn('DeployAppDetailDrawer: failed to sync app status:', err);
  }
}

function stopPolling(): void {
  if (pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
  pollController?.abort();
  pollController = null;
  pollInFlight = false;
}

function wipeSecretsAndDrafts(): void {
  envKeyDraft.value = '';
  envValueDraft.value = '';
  envRevealValue.value = false;
  envIsSecret.value = true;
  envIsBuildArg.value = false;
  triggerApprovalId.value = '';
  rollbackTarget.value = null;
  rollbackApprovalId.value = '';
  envApprovalId.value = '';
  deleteEnvTarget.value = null;
  deleteEnvApprovalId.value = '';
  rotateApprovalId.value = '';
  rotatedSecretOnce.value = null;
}

function abortAllAsync(): void {
  drawerEpoch += 1;
  stopPolling();
  buildStream.reset();
  streamingReleaseId.value = null;
  liveSlotOverride.value = null;
  loadController?.abort(); loadController = null;
  logController?.abort(); logController = null;
  mutateController?.abort(); mutateController = null;
  loadingReleases.value = false; loadingLog.value = false; loadingEnv.value = false;
  deploying.value = false; cancellingRelease.value = false; rollingBackId.value = null;
  savingEnv.value = false; deletingEnvKey.value = null; rotatingSecret.value = false;
  if (awaitingStepUp) {
    awaitingStepUp = false;
    appStore.cancelStepUp();
  }
}

async function startReleaseStream(appId: string, releaseId: string): Promise<void> {
  const myEpoch = drawerEpoch;
  const reqWs = props.workspaceId;
  selectedReleaseId.value = releaseId;
  streamingReleaseId.value = releaseId;

  const outcome = await buildStream.start({
    url: buildDeployReleaseStreamUrl(appId, releaseId),
    workspaceId: reqWs,
    allowFallback: true,
    onDone: (ev) => {
      if (ev.summary_json && typeof ev.summary_json === 'object' && !Array.isArray(ev.summary_json)) {
        const sj = ev.summary_json as Record<string, unknown>;
        const rawSlot = sj.active_slot ?? sj.slot;
        if (rawSlot === DEPLOY_SLOT.BLUE || rawSlot === DEPLOY_SLOT.GREEN) {
          const rawPort = sj.active_upstream_port ?? sj.upstream_port;
          liveSlotOverride.value = {
            slot: rawSlot,
            port: typeof rawPort === 'number' && Number.isFinite(rawPort) ? rawPort : null,
          };
        }
      }
    },
  });
  if (!isCurrent(myEpoch, appId, reqWs)) return;

  if (outcome.status === SSE_STREAM_STATE.FALLBACK) {
    streamingReleaseId.value = null;
    if (hasActiveRelease.value) {
      ensurePolling();
    }
    return;
  }

  if (outcome.status === SSE_STREAM_STATE.DONE || outcome.status === SSE_STREAM_STATE.ERROR) {
    stopPolling();
    const ctrl = new AbortController();
    pollController = ctrl;
    try {
      const relRes = await listDeployReleases(appId, { limit: 30 }, ctrl.signal);
      if (isCurrent(myEpoch, appId, reqWs) && !ctrl.signal.aborted && Array.isArray(relRes.data)) {
        releases.value = relRes.data;
      }
      await syncAppStatus(appId, myEpoch, reqWs, ctrl.signal, true);
    } catch (err) {
      if (!isAbortError(err) && isCurrent(myEpoch, appId, reqWs)) {
        console.warn('DeployAppDetailDrawer: post-stream refresh failed:', err);
      }
    }
  }
}

async function handleCancelBuild(): Promise<void> {
  const rel = activeBuildRelease.value;
  const releaseId = rel?.id ?? streamingReleaseId.value ?? selectedReleaseId.value;
  if (!props.app || !releaseId || cancellingRelease.value || !canTriggerDeploy.value) return;
  const appId = props.app.id;
  const myEpoch = drawerEpoch;
  cancellingRelease.value = true;
  errorMessage.value = null;
  try {
    await cancelDeployRelease(appId, releaseId);
    buildStream.stop();
    if (!isCurrent(myEpoch, appId)) return;
    actionNotice.value = `Cancellation requested for release ${rel ? `#${rel.release_number}` : releaseId.slice(0, 8)}.`;
    void pollReleases();
  } catch (err) {
    if (isAbortError(err) || !isCurrent(myEpoch, appId)) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to cancel active build.';
  } finally {
    if (myEpoch === drawerEpoch) cancellingRelease.value = false;
  }
}

function ensurePolling(): void {
  if (pollTimer || !props.open || !props.app) return;
  pollTimer = setInterval(() => {
    void pollReleases();
  }, DEPLOY_POLL_INTERVAL_MS);
}

async function fetchReleaseLog(releaseId: string): Promise<void> {
  if (!props.app) return;
  const appId = props.app.id;
  const myEpoch = drawerEpoch;
  selectedReleaseId.value = releaseId;
  const rel = releases.value.find((r) => r.id === releaseId);
  if (rel && isActiveDeployReleaseStatus(rel.status)) {
    void startReleaseStream(appId, releaseId);
    return;
  }
  if (streamingReleaseId.value && streamingReleaseId.value !== releaseId) {
    buildStream.stop();
    streamingReleaseId.value = null;
  }
  logController?.abort();
  const ctrl = new AbortController();
  logController = ctrl;
  loadingLog.value = true;
  try {
    const res = await getDeployReleaseLog(appId, releaseId, ctrl.signal);
    if (!isCurrent(myEpoch, appId) || ctrl.signal.aborted) return;
    activeLog.value = res.data;
  } catch (err) {
    if (isAbortError(err) || !isCurrent(myEpoch, appId)) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to load build log.';
  } finally {
    if (isCurrent(myEpoch, appId)) loadingLog.value = false;
  }
}

async function loadDrawerData(): Promise<void> {
  if (!props.open || !props.app) return;
  const appId = props.app.id;
  const reqWs = props.workspaceId;
  const myEpoch = drawerEpoch;
  loadController?.abort();
  const ctrl = new AbortController();
  loadController = ctrl;
  loadingReleases.value = true;
  loadingEnv.value = true;
  errorMessage.value = null;
  try {
    const [relRes, envRes] = await Promise.all([
      listDeployReleases(appId, { limit: 30 }, ctrl.signal),
      listDeployEnvVars(appId, ctrl.signal),
    ]);
    if (!isCurrent(myEpoch, appId, reqWs) || ctrl.signal.aborted) return;
    releases.value = Array.isArray(relRes.data) ? relRes.data : [];
    envVars.value = Array.isArray(envRes.data) ? envRes.data : [];
    if (releases.value[0] && !selectedReleaseId.value) {
      if (isActiveDeployReleaseStatus(releases.value[0].status)) {
        void startReleaseStream(appId, releases.value[0].id);
      } else {
        void fetchReleaseLog(releases.value[0].id);
      }
    } else if (hasActiveRelease.value) {
      ensurePolling();
    }
    await syncAppStatus(appId, myEpoch, reqWs, ctrl.signal, false);
  } catch (err) {
    if (isAbortError(err) || ctrl.signal.aborted || !isCurrent(myEpoch, appId, reqWs)) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to load deploy app details.';
  } finally {
    if (isCurrent(myEpoch, appId, reqWs)) {
      loadingReleases.value = false;
      loadingEnv.value = false;
    }
  }
}

async function pollReleases(): Promise<void> {
  if (!props.open || !props.app || pollInFlight) return;
  const appId = props.app.id;
  const reqWs = props.workspaceId;
  const myEpoch = drawerEpoch;
  pollInFlight = true;
  pollController?.abort();
  const ctrl = new AbortController();
  pollController = ctrl;
  try {
    const res = await listDeployReleases(appId, { limit: 30 }, ctrl.signal);
    if (!isCurrent(myEpoch, appId, reqWs) || ctrl.signal.aborted) return;
    releases.value = Array.isArray(res.data) ? res.data : [];
    const targetId = selectedReleaseId.value ?? releases.value[0]?.id;
    if (targetId) void fetchReleaseLog(targetId);
    if (!hasActiveRelease.value) {
      if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
      await syncAppStatus(appId, myEpoch, reqWs, ctrl.signal, true);
      if (pollController === ctrl && !hasActiveRelease.value && !ctrl.signal.aborted) stopPolling();
    }
  } catch (err) {
    if (!isAbortError(err) && isCurrent(myEpoch, appId, reqWs)) {
      errorMessage.value = err instanceof Error ? err.message : 'Failed to poll release progress.';
    }
  } finally {
    if (pollController === ctrl) pollInFlight = false;
  }
}

watch(envIsSecret, (sec) => {
  if (sec) envIsBuildArg.value = false;
});

watch(
  [() => props.open, () => props.app?.id, () => props.workspaceId],
  ([isOpen]) => {
    abortAllAsync();
    wipeSecretsAndDrafts();
    releases.value = [];
    envVars.value = [];
    activeLog.value = null;
    selectedReleaseId.value = null;
    errorMessage.value = null;
    actionNotice.value = null;
    activeSubTab.value = SUBTAB.RELEASES;
    if (isOpen && props.app) {
      void loadDrawerData();
    }
  },
  { immediate: true },
);

onBeforeUnmount(() => {
  abortAllAsync();
  wipeSecretsAndDrafts();
});

onUnmounted(() => {
  abortAllAsync();
  wipeSecretsAndDrafts();
});

async function acquireStepUp(actionSummary: string, action: string, targetId: string): Promise<string | null> {
  awaitingStepUp = true;
  try {
    return await appStore.requestStepUp({ actionSummary, resourceId: targetId, action, targetId });
  } finally {
    awaitingStepUp = false;
  }
}

async function handleDeployNow(): Promise<void> {
  if (!props.app || deploying.value || !canTriggerDeploy.value) return;
  if (isPrivilegedApp.value && !props.isAdmin) {
    errorMessage.value = 'Workspace Admin role is required to deploy privileged apps.';
    return;
  }
  if (needsTriggerGov.value && !auth.canBypassFourEyes && !APPROVAL_UUID_REGEX.test(triggerApprovalId.value.trim())) {
    errorMessage.value = 'Approved 4-Eyes ticket UUID is required to deploy this app.';
    return;
  }
  const { id: appId, slug: appSlug } = props.app;
  const myEpoch = drawerEpoch;
  deploying.value = true;
  errorMessage.value = null;
  loadController?.abort();
  pollController?.abort();
  mutateController?.abort();
  const ctrl = new AbortController();
  mutateController = ctrl;
  try {
    let stepUpToken: string | undefined;
    if (needsTriggerGov.value) {
      const tok = await acquireStepUp(`Trigger Deploy (${appSlug})`, ACTION_DEPLOY_APP_TRIGGER, appId);
      if (!tok || !isCurrent(myEpoch, appId)) return;
      stepUpToken = tok;
    }
    const res = await triggerDeployApp(appId, {}, stepUpToken, {
      approvalRequestId: triggerApprovalId.value.trim() || undefined,
      signal: ctrl.signal,
    });
    if (!isCurrent(myEpoch, appId)) return;
    releases.value = [res.data, ...releases.value.filter((r) => r.id !== res.data.id)];
    selectedReleaseId.value = res.data.id;
    actionNotice.value = `Release #${res.data.release_number} queued.`;
    triggerApprovalId.value = '';
    if (isActiveDeployReleaseStatus(res.data.status)) {
      void startReleaseStream(appId, res.data.id);
    } else {
      ensurePolling();
    }
  } catch (err) {
    if (isAbortError(err) || !isCurrent(myEpoch, appId)) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to trigger deployment.';
  } finally {
    if (myEpoch === drawerEpoch) deploying.value = false;
  }
}

async function executeRollback(release: DeployReleaseDto): Promise<void> {
  if (!props.app || !canTriggerDeploy.value || rollingBackId.value || !canRollbackDeployRelease(props.app, release)) return;
  if (isPrivilegedApp.value && !props.isAdmin) {
    errorMessage.value = 'Workspace Admin role is required to rollback privileged apps.';
    return;
  }
  if (!auth.canBypassFourEyes) {
    if (rollbackTarget.value?.id !== release.id) {
      rollbackTarget.value = release;
      rollbackApprovalId.value = '';
      errorMessage.value = null;
      return;
    }
    if (!APPROVAL_UUID_REGEX.test(rollbackApprovalId.value.trim())) {
      errorMessage.value = 'Approved 4-Eyes ticket UUID is required to rollback this release.';
      return;
    }
  }
  const { id: appId, slug: appSlug } = props.app;
  const myEpoch = drawerEpoch;
  rollingBackId.value = release.id;
  errorMessage.value = null;
  loadController?.abort();
  pollController?.abort();
  mutateController?.abort();
  const ctrl = new AbortController();
  mutateController = ctrl;
  try {
    const tok = await acquireStepUp(`Rollback ${appSlug} to #${release.release_number}`, ACTION_DEPLOY_APP_ROLLBACK, `${appId}:${release.id}`);
    if (!tok || !isCurrent(myEpoch, appId)) return;
    const res = await rollbackDeployRelease(appId, release.id, tok, {
      approvalRequestId: rollbackApprovalId.value.trim() || undefined,
      signal: ctrl.signal,
    });
    if (!isCurrent(myEpoch, appId)) return;
    releases.value = [res.data, ...releases.value.filter((r) => r.id !== res.data.id)];
    selectedReleaseId.value = res.data.id;
    rollbackTarget.value = null;
    rollbackApprovalId.value = '';
    actionNotice.value = `Rollback release #${res.data.release_number} queued.`;
    ensurePolling();
  } catch (err) {
    if (isAbortError(err) || !isCurrent(myEpoch, appId)) return;
    errorMessage.value = err instanceof Error ? err.message : 'Rollback failed.';
  } finally {
    if (myEpoch === drawerEpoch) rollingBackId.value = null;
  }
}

async function handleSaveEnvVar(): Promise<void> {
  if (!props.app || savingEnv.value || !canMutateEnv.value) return;
  const key = envKeyDraft.value.trim();
  const val = envValueDraft.value;
  if (!key) { errorMessage.value = 'Environment variable key is required.'; return; }
  if (envIsSecret.value && envIsBuildArg.value) { errorMessage.value = 'Secret environment variables cannot also be marked as build args.'; return; }
  if (needsEnvGov.value && !props.isAdmin) { errorMessage.value = 'Workspace Admin role is required to mutate env vars on this app.'; return; }
  if (needsEnvGov.value && !auth.canBypassFourEyes && !APPROVAL_UUID_REGEX.test(envApprovalId.value.trim())) {
    errorMessage.value = 'Approved 4-Eyes ticket UUID is required to modify env vars.';
    return;
  }
  const appId = props.app.id;
  const myEpoch = drawerEpoch;
  savingEnv.value = true;
  errorMessage.value = null;
  loadController?.abort();
  mutateController?.abort();
  const ctrl = new AbortController();
  mutateController = ctrl;
  try {
    let stepUpToken: string | undefined;
    if (needsEnvGov.value) {
      const tok = await acquireStepUp(`Update Env Var ${key}`, ACTION_DEPLOY_APP_MUTATE, appId);
      if (!tok || !isCurrent(myEpoch, appId)) return;
      stepUpToken = tok;
    }
    const res = await upsertDeployEnvVars(
      appId,
      [{ key, ...(val.length > 0 ? { value: val } : {}), is_secret: envIsSecret.value, is_build_arg: envIsSecret.value ? false : envIsBuildArg.value }],
      stepUpToken,
      { approvalRequestId: envApprovalId.value.trim() || undefined, signal: ctrl.signal },
    );
    if (!isCurrent(myEpoch, appId)) return;
    envVars.value = Array.isArray(res.data) ? res.data : envVars.value;
    envKeyDraft.value = '';
    envValueDraft.value = '';
    envRevealValue.value = false;
    envApprovalId.value = '';
    actionNotice.value = `Saved environment variable ${key}.`;
  } catch (err) {
    if (isAbortError(err) || !isCurrent(myEpoch, appId)) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to save environment variable.';
  } finally {
    if (myEpoch === drawerEpoch) savingEnv.value = false;
  }
}

async function handleDeleteEnvVar(envKey: string): Promise<void> {
  if (!props.app || deletingEnvKey.value || !canMutateEnv.value) return;
  if (needsEnvGov.value && !props.isAdmin) return;
  if (needsEnvGov.value && !auth.canBypassFourEyes) {
    if (deleteEnvTarget.value !== envKey) {
      deleteEnvTarget.value = envKey;
      deleteEnvApprovalId.value = '';
      errorMessage.value = null;
      return;
    }
    if (!APPROVAL_UUID_REGEX.test(deleteEnvApprovalId.value.trim())) {
      errorMessage.value = 'Approved 4-Eyes ticket UUID is required to delete this env var.';
      return;
    }
  }
  const appId = props.app.id;
  const myEpoch = drawerEpoch;
  deletingEnvKey.value = envKey;
  errorMessage.value = null;
  loadController?.abort();
  mutateController?.abort();
  const ctrl = new AbortController();
  mutateController = ctrl;
  try {
    let stepUpToken: string | undefined;
    if (needsEnvGov.value) {
      const tok = await acquireStepUp(`Delete Env Var ${envKey}`, ACTION_DEPLOY_APP_MUTATE, appId);
      if (!tok || !isCurrent(myEpoch, appId)) return;
      stepUpToken = tok;
    }
    await deleteDeployEnvVar(appId, envKey, stepUpToken, {
      approvalRequestId: needsEnvGov.value ? deleteEnvApprovalId.value.trim() || undefined : undefined,
      signal: ctrl.signal,
    });
    if (!isCurrent(myEpoch, appId)) return;
    envVars.value = envVars.value.filter((v) => v.env_key !== envKey);
    if (deleteEnvTarget.value === envKey) {
      deleteEnvTarget.value = null;
      deleteEnvApprovalId.value = '';
    }
    actionNotice.value = `Deleted environment variable ${envKey}.`;
  } catch (err) {
    if (isAbortError(err) || !isCurrent(myEpoch, appId)) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to delete environment variable.';
  } finally {
    if (myEpoch === drawerEpoch) deletingEnvKey.value = null;
  }
}

async function handleRotateWebhookSecret(): Promise<void> {
  if (!props.app || rotatingSecret.value || !canRotateWebhook.value) return;
  if (!auth.canBypassFourEyes && !APPROVAL_UUID_REGEX.test(rotateApprovalId.value.trim())) {
    errorMessage.value = 'Approved 4-Eyes ticket UUID is required to rotate webhook secret.';
    return;
  }
  const { id: appId, slug: appSlug } = props.app;
  const myEpoch = drawerEpoch;
  rotatingSecret.value = true;
  errorMessage.value = null;
  loadController?.abort();
  mutateController?.abort();
  const ctrl = new AbortController();
  mutateController = ctrl;
  try {
    const tok = await acquireStepUp(`Rotate Webhook Secret (${appSlug})`, ACTION_DEPLOY_APP_MUTATE, appId);
    if (!tok || !isCurrent(myEpoch, appId)) return;
    const res = await rotateDeployWebhookSecret(appId, tok, {
      approvalRequestId: rotateApprovalId.value.trim() || undefined,
      signal: ctrl.signal,
    });
    if (!isCurrent(myEpoch, appId)) return;
    const oneTimeSecret = res.data.webhook_secret ?? null;
    const { webhook_secret: _drop, ...sanitized } = res.data;
    rotatedSecretOnce.value = oneTimeSecret;
    rotateApprovalId.value = '';
    actionNotice.value = 'Webhook secret rotated. Copy it now — it will not be shown again.';
    emit('updated', sanitized);
  } catch (err) {
    if (isAbortError(err) || !isCurrent(myEpoch, appId)) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to rotate webhook secret.';
  } finally {
    if (myEpoch === drawerEpoch) rotatingSecret.value = false;
  }
}
</script>

<template>
  <SlideOverDrawer
    :open="open"
    :title="app ? `${app.name} (${app.slug})` : 'Deploy Application'"
    :subtitle="app ? `${deployBuildKindLabel(app.build_kind)} · ${app.repo_url} @ ${app.branch}` : ''"
    width="min(780px, 100vw)"
    @close="emit('close')"
  >
    <div v-if="app" class="drawer-stack">
      <div class="subtab-bar" role="tablist" aria-label="Deploy app sections">
        <button type="button" role="tab" class="subtab-btn" :aria-selected="activeSubTab === SUBTAB.RELEASES" data-testid="deploy-subtab-releases" @click="activeSubTab = SUBTAB.RELEASES">
          Releases &amp; Logs
        </button>
        <button type="button" role="tab" class="subtab-btn" :aria-selected="activeSubTab === SUBTAB.RUNTIME" data-testid="deploy-subtab-runtime" @click="activeSubTab = SUBTAB.RUNTIME">
          Runtime
        </button>
        <button type="button" role="tab" class="subtab-btn" :aria-selected="activeSubTab === SUBTAB.ENV" data-testid="deploy-subtab-env" @click="activeSubTab = SUBTAB.ENV">
          Env Vault ({{ envVars.length }})
        </button>
        <button type="button" role="tab" class="subtab-btn" :aria-selected="activeSubTab === SUBTAB.WEBHOOK" data-testid="deploy-subtab-webhook" @click="activeSubTab = SUBTAB.WEBHOOK">
          Webhook &amp; Settings
        </button>
      </div>

      <div v-if="actionNotice" class="notice-inline" role="status">
        <span>{{ actionNotice }}</span>
        <button type="button" class="btn btn-ghost btn-xs" @click="actionNotice = null">Dismiss</button>
      </div>
      <div v-if="errorMessage" class="alert-banner" role="alert">
        <BaseIcon name="alert-circle" :size="16" />
        <span>{{ errorMessage }}</span>
      </div>

      <!-- SUBTAB 1: RELEASES & LOGS -->
      <section v-if="activeSubTab === SUBTAB.RELEASES" class="section-stack">
        <div class="toolbar-row">
          <div class="meta-pills">
            <span class="badge" :class="deployStatusBadgeClass(app.last_status)" data-testid="drawer-app-last-status">{{ capitalizeLabel(app.last_status) }}</span>
            <span
              v-if="displayActiveSlot"
              class="badge font-mono"
              :class="displayActiveSlot === DEPLOY_SLOT.GREEN ? 'badge-emerald' : 'badge-sky'"
              data-testid="deploy-active-slot-badge"
            >
              {{ displayActiveSlot.toUpperCase() }}<template v-if="displayActivePort"> :{{ displayActivePort }}</template>
            </span>
            <span v-if="buildStream.isStreaming.value" class="badge badge-emerald font-mono">Live SSE</span>
            <span v-else-if="hasActiveRelease" class="badge badge-amber">Polling every 2s...</span>
          </div>
          <div class="btn-row">
            <button
              v-if="canCancelActiveBuild"
              type="button"
              class="btn btn-danger btn-xs"
              data-testid="drawer-cancel-release-btn"
              :disabled="cancellingRelease"
              @click="handleCancelBuild"
            >
              <span v-if="cancellingRelease" class="spinner" aria-hidden="true" />
              <BaseIcon v-else name="x" :size="13" />
              <span>Cancel Build</span>
            </button>
            <button type="button" class="btn btn-secondary btn-xs" :disabled="loadingReleases" @click="loadDrawerData">
              <BaseIcon name="refresh" :size="13" /><span>Refresh</span>
            </button>
            <button v-if="canTriggerDeploy" type="button" class="btn btn-primary btn-xs" data-testid="drawer-deploy-now-btn" :disabled="deploying" @click="handleDeployNow">
              <span v-if="deploying" class="spinner" aria-hidden="true" />
              <BaseIcon v-else name="zap" :size="13" />
              <span>Deploy Now</span>
            </button>
          </div>
        </div>

        <FourEyesApprovalBar
          v-if="needsTriggerGov && canTriggerDeploy"
          v-model="triggerApprovalId"
          :action-kind="ACTION_DEPLOY_APP_TRIGGER"
          :target-id="app.id"
          :payload="triggerApprovalPayload"
          mandatory
          :disabled="deploying"
        />

        <div v-if="rollbackTarget" class="card pad-card">
          <div class="toolbar-row">
            <strong>Confirm 4-Eyes Rollback to Release #{{ rollbackTarget.release_number }}</strong>
            <button type="button" class="btn btn-ghost btn-xs" @click="rollbackTarget = null; rollbackApprovalId = ''">Cancel</button>
          </div>
          <FourEyesApprovalBar
            v-model="rollbackApprovalId"
            :action-kind="ACTION_DEPLOY_APP_ROLLBACK"
            :target-id="`${app.id}:${rollbackTarget.id}`"
            :payload="rollbackApprovalPayload"
            input-test-id="deploy-rollback-approval-input"
            mandatory
            :disabled="Boolean(rollingBackId)"
          />
          <div class="btn-row-end">
            <button type="button" class="btn btn-primary btn-xs" :disabled="Boolean(rollingBackId)" @click="executeRollback(rollbackTarget)">
              Execute Rollback
            </button>
          </div>
        </div>

        <div class="table-scroll-wrapper">
          <table class="operational-table">
            <thead>
              <tr>
                <th scope="col">Release</th>
                <th scope="col">Trigger</th>
                <th scope="col">Status</th>
                <th scope="col">Commit / Tag</th>
                <th scope="col" class="text-right">Duration</th>
                <th scope="col" class="text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              <tr v-if="!loadingReleases && releases.length === 0">
                <td colspan="6" class="empty-cell">No releases triggered yet.</td>
              </tr>
              <tr v-for="rel in releases" :key="rel.id">
                <td class="font-mono">#{{ rel.release_number }}</td>
                <td><span class="badge badge-neutral">{{ capitalizeLabel(rel.trigger_kind) }}</span></td>
                <td><span class="badge compact-badge" :class="deployStatusBadgeClass(rel.status)">{{ capitalizeLabel(rel.status) }}</span></td>
                <td>
                  <div class="cell-col">
                    <span class="font-mono">{{ rel.commit_sha ? rel.commit_sha.slice(0, 8) : '--' }}</span>
                    <span v-if="rel.image_tag" class="sub-copy font-mono">{{ rel.image_tag }}</span>
                  </div>
                </td>
                <td class="text-right font-mono">{{ rel.duration_ms !== null ? `${rel.duration_ms} ms` : '--' }}</td>
                <td class="text-right">
                  <div class="row-actions">
                    <button type="button" class="btn btn-secondary btn-xs" @click="fetchReleaseLog(rel.id)">View Log</button>
                    <button
                      type="button"
                      class="btn btn-secondary btn-xs"
                      :data-testid="`rollback-release-${rel.id}`"
                      :disabled="!canRollbackDeployRelease(app, rel) || !canTriggerDeploy || rollingBackId === rel.id"
                      @click="executeRollback(rel)"
                    >
                      Rollback
                    </button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <div v-if="showLiveStreamView" class="phase-strip card" data-testid="deploy-phase-strip">
          <div class="phase-pills">
            <span
              v-for="(step, idx) in PIPELINE_STEPS"
              :key="step.key"
              class="badge font-mono"
              :class="phasePillClass(idx)"
              :data-testid="`deploy-phase-pill-${step.key}`"
            >
              {{ step.label }}
            </span>
          </div>
          <p v-if="buildStream.phaseMessage.value" class="sub-copy font-mono">
            {{ buildStream.phaseMessage.value }}
          </p>
        </div>

        <LiveStreamTerminal
          v-if="showLiveStreamView"
          :title="`Live Build Stream${activeBuildRelease ? ` · Release #${activeBuildRelease.release_number}` : ''}`"
          :state="buildStream.state.value"
          :lines="buildStream.lines.value"
          :evicted-lines="buildStream.evictedLines.value"
          :auto-scroll="buildStream.autoScroll.value"
          :error-message="buildStream.errorMessage.value"
          empty-text="Streaming build output from agent..."
          test-id="deploy-build-log-pane"
          @toggle-auto-scroll="buildStream.toggleAutoScroll"
        />

        <div v-else class="log-card card" data-testid="deploy-build-log-pane">
          <div class="log-head">
            <span class="font-mono log-title">
              Build Log {{ activeLog ? `· Release #${activeLog.release_number}` : '' }}
            </span>
            <div class="btn-row">
              <span v-if="activeLog?.log_truncated" class="badge badge-amber">Truncated</span>
              <CopyButton v-if="activeLog?.build_log" :value="activeLog.build_log" size="xs" label="Copy Log" />
            </div>
          </div>
          <div v-if="activeLog?.error_message" class="alert-banner log-err" role="alert">{{ activeLog.error_message }}</div>
          <pre class="log-pre font-mono">{{ loadingLog ? 'Loading build log...' : activeLog?.build_log || 'Select a release or click Deploy Now to inspect build output.' }}</pre>
        </div>
      </section>

      <!-- SUBTAB 2: LIVE RUNTIME -->
      <DeployRuntimePanel
        v-else-if="activeSubTab === SUBTAB.RUNTIME"
        :app="app"
        :workspace-id="workspaceId"
        :is-operator-or-higher="canManageRuntimeContainers"
      />

      <!-- SUBTAB 2: ENV VAULT -->
      <section v-else-if="activeSubTab === SUBTAB.ENV" class="section-stack">
        <div v-if="canMutateEnv" class="card pad-card">
          <div class="form-grid-2">
            <div class="field-group">
              <label :for="envKeyId" class="field-label">Variable Key</label>
              <input :id="envKeyId" v-model="envKeyDraft" type="text" class="input font-mono" autocomplete="off" placeholder="DATABASE_URL" data-testid="env-key-input" :disabled="savingEnv" />
            </div>
            <div class="field-group">
              <label :for="envValId" class="field-label">Value (Encrypted at Rest)</label>
              <div class="input-secret-group">
                <input :id="envValId" v-model="envValueDraft" :type="envRevealValue ? 'text' : 'password'" class="input font-mono" autocomplete="off" placeholder="Enter value" data-testid="env-value-input" :disabled="savingEnv" />
                <button type="button" class="input-secret-btn" :aria-label="envRevealValue ? 'Hide value' : 'Show value'" @click="envRevealValue = !envRevealValue">
                  <BaseIcon :name="envRevealValue ? 'eye-off' : 'eye'" :size="14" />
                </button>
              </div>
            </div>
          </div>
          <div class="env-flags-row">
            <label class="flag-check">
              <input v-model="envIsSecret" type="checkbox" data-testid="env-is-secret-checkbox" :disabled="savingEnv" />
              <span>Secret (Write-Only, Never Returned)</span>
            </label>
            <label class="flag-check">
              <input v-model="envIsBuildArg" type="checkbox" data-testid="env-is-build-arg-checkbox" :disabled="savingEnv || envIsSecret" />
              <span>Docker Build Arg {{ envIsSecret ? '(Disabled for Secrets)' : '' }}</span>
            </label>
            <button type="button" class="btn btn-primary btn-xs" data-testid="env-save-btn" :disabled="savingEnv || !envKeyDraft.trim()" @click="handleSaveEnvVar">
              <span v-if="savingEnv" class="spinner" aria-hidden="true" />
              <span>Save Env Var</span>
            </button>
          </div>
          <FourEyesApprovalBar
            v-if="needsEnvGov && isAdmin"
            v-model="envApprovalId"
            :action-kind="ACTION_DEPLOY_APP_MUTATE"
            :target-id="app.id"
            :payload="envUpsertApprovalPayload"
            mandatory
            :disabled="savingEnv"
          />
        </div>

        <div v-if="deleteEnvTarget && needsEnvGov && isAdmin" class="card pad-card" data-testid="env-delete-confirm-card">
          <div class="toolbar-row">
            <strong>Confirm 4-Eyes Delete Env Var <code class="font-mono">{{ deleteEnvTarget }}</code></strong>
            <button type="button" class="btn btn-ghost btn-xs" @click="deleteEnvTarget = null; deleteEnvApprovalId = ''">Cancel</button>
          </div>
          <FourEyesApprovalBar
            v-model="deleteEnvApprovalId"
            :action-kind="ACTION_DEPLOY_APP_MUTATE"
            :target-id="app.id"
            :payload="deleteEnvApprovalPayload"
            input-test-id="env-delete-approval-input"
            mandatory
            :disabled="Boolean(deletingEnvKey)"
          />
          <div class="btn-row-end">
            <button type="button" class="btn btn-danger btn-xs" data-testid="confirm-delete-env-btn" :disabled="Boolean(deletingEnvKey)" @click="handleDeleteEnvVar(deleteEnvTarget)">Confirm Delete</button>
          </div>
        </div>

        <div class="table-scroll-wrapper">
          <table class="operational-table">
            <thead>
              <tr>
                <th scope="col">Key</th>
                <th scope="col">Value</th>
                <th scope="col">Flags</th>
                <th scope="col" class="text-right">Updated</th>
                <th scope="col" class="text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              <tr v-if="!loadingEnv && envVars.length === 0">
                <td colspan="5" class="empty-cell">No environment variables configured.</td>
              </tr>
              <tr v-for="v in envVars" :key="v.id">
                <td class="font-mono font-semibold">{{ v.env_key }}</td>
                <td class="font-mono">{{ v.is_secret ? '•••••••• (encrypted)' : (v.value ?? '--') }}</td>
                <td>
                  <div class="meta-pills">
                    <span v-if="v.is_secret" class="badge badge-amber">Secret</span>
                    <span v-if="v.is_build_arg" class="badge badge-sky">Build Arg</span>
                    <span v-if="!v.is_secret && !v.is_build_arg" class="badge badge-neutral">Runtime</span>
                  </div>
                </td>
                <td class="text-right font-mono">{{ formatRelativeTime(v.updated_at) }}</td>
                <td class="text-right">
                  <div class="row-actions">
                    <button v-if="canMutateEnv" type="button" class="btn btn-danger btn-xs" :data-testid="`delete-env-${v.env_key}`" :disabled="deletingEnvKey === v.env_key" @click="handleDeleteEnvVar(v.env_key)">
                      Delete
                    </button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <!-- SUBTAB 3: WEBHOOK & SETTINGS -->
      <section v-else class="section-stack">
        <div class="card pad-card">
          <span class="field-label">Auto-Deploy Webhook Endpoint (GitHub HMAC-SHA256 / GitLab Token)</span>
          <div class="webhook-url-row">
            <code class="font-mono url-code">{{ webhookFullUrl }}</code>
            <CopyButton :value="webhookFullUrl" label="Copy URL" size="xs" />
          </div>
          <p class="sub-copy">
            Send <code>X-Hub-Signature-256: sha256=&lt;hmac&gt;</code> (GitHub) or <code>X-Gitlab-Token: &lt;secret&gt;</code> (GitLab).
            Auto-deploy is currently <strong>{{ app.auto_deploy ? 'Enabled' : 'Disabled' }}</strong>.
          </p>
        </div>

        <div v-if="rotatedSecretOnce" class="secret-reveal-banner" role="status" data-testid="drawer-rotated-secret-banner">
          <div class="toolbar-row">
            <strong>New One-Time Webhook Secret</strong>
            <div class="btn-row">
              <CopyButton :value="rotatedSecretOnce" label="Copy Secret" size="xs" />
              <button type="button" class="btn btn-ghost btn-xs" @click="rotatedSecretOnce = null">Dismiss</button>
            </div>
          </div>
          <code class="font-mono secret-code">{{ rotatedSecretOnce }}</code>
        </div>

        <div v-if="canRotateWebhook" class="card pad-card">
          <div class="toolbar-row">
            <div>
              <strong>Rotate Webhook Secret</strong>
              <p class="sub-copy">Immediately invalidates the prior HMAC secret and returns a new one-time secret.</p>
            </div>
            <button type="button" class="btn btn-secondary btn-xs" data-testid="rotate-webhook-secret-btn" :disabled="rotatingSecret" @click="handleRotateWebhookSecret">
              <span v-if="rotatingSecret" class="spinner" aria-hidden="true" />
              <BaseIcon v-else name="key-round" :size="13" />
              <span>Rotate Webhook Secret</span>
            </button>
          </div>
          <FourEyesApprovalBar
            v-model="rotateApprovalId"
            :action-kind="ACTION_DEPLOY_APP_MUTATE"
            :target-id="app.id"
            :payload="rotateApprovalPayload"
            mandatory
            :disabled="rotatingSecret"
          />
        </div>
      </section>
    </div>
  </SlideOverDrawer>
</template>

<style scoped>
.drawer-stack, .section-stack { display: flex; flex-direction: column; gap: 12px; }
.subtab-bar { display: flex; gap: 8px; border-bottom: 1px solid var(--color-border-subtle); padding-bottom: 8px; flex-wrap: wrap; }
.subtab-btn { height: 32px; padding: 0 12px; border-radius: var(--rounded-md); border: 1px solid transparent; background: transparent; color: var(--text-secondary); font-size: var(--text-caption); font-weight: 500; }
.subtab-btn:focus-visible { outline: 2px solid var(--focus-ring); outline-offset: 2px; }
.subtab-btn[aria-selected="true"] { background-color: var(--bg-card); border-color: var(--color-border-strong); color: var(--text-primary); font-weight: 600; }
.toolbar-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.meta-pills, .btn-row, .row-actions { display: inline-flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.btn-row-end { display: flex; justify-content: flex-end; gap: 8px; }
.cell-col { display: flex; flex-direction: column; gap: 2px; }
.sub-copy { font-size: 11px; color: var(--text-muted); margin: 0; }
.compact-badge { align-self: flex-start; width: fit-content; }
.pad-card { padding: 14px; display: flex; flex-direction: column; gap: 10px; }
.phase-strip { padding: 10px 12px; display: flex; flex-direction: column; gap: 6px; }
.phase-pills { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.form-grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
.env-flags-row { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.flag-check { display: inline-flex; align-items: center; gap: 6px; font-size: var(--text-caption); color: var(--text-secondary); }
.log-card { overflow: hidden; }
.log-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 10px 14px; border-bottom: 1px solid var(--color-border-subtle); background-color: var(--surface-2); }
.log-title { font-size: var(--text-caption); font-weight: 600; color: var(--text-primary); }
.log-err { margin: 10px 14px 0; }
.log-pre { margin: 0; padding: 12px 14px; background-color: var(--bg-terminal); color: var(--text-secondary); font-size: 12px; line-height: 1.5; max-height: 280px; overflow: auto; white-space: pre-wrap; word-break: break-word; }
.webhook-url-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 8px 10px; border-radius: var(--rounded-md); background-color: var(--bg-field); border: 1px solid var(--color-border-subtle); flex-wrap: wrap; }
.url-code, .secret-code { font-size: 12px; word-break: break-all; color: var(--text-primary); }
.secret-reveal-banner { padding: 12px 14px; border-radius: var(--rounded-md); background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); display: flex; flex-direction: column; gap: 8px; }
.notice-inline { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 10px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.empty-cell { text-align: center; color: var(--text-muted); padding: 20px 12px; }
@media (max-width: 767.98px) {
  .form-grid-2 { grid-template-columns: 1fr; }
  .subtab-btn { min-height: 44px; }
}
</style>
