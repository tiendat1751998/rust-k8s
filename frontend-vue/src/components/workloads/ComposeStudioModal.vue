<script setup lang="ts">
import { computed, onBeforeUnmount, onUnmounted, ref, useId, watch } from 'vue';
import { ApiError } from '@/api/client';
import {
  isFourEyesApprovalRequiredError,
  validateOptionalApprovalUuid,
} from '@/api/approvals';
import {
  ACTION_DOCKER_STACK_BIND_MOUNT,
  ACTION_DOCKER_STACK_REMOVE_VOLUMES,
  COMPOSE_ACTION,
  COMPOSE_DEPLOY_STATUS,
  COMPOSE_ENV_MODE,
  DEFAULT_COMPOSE_LOG_TAIL_LINES,
  DOCKER_STACK_KIND,
  buildComposeActionStreamUrl,
  buildComposeDownVolumesApprovalPayload,
  getComposeDeployLog,
  parseDotenvLines,
  runComposeStackAction,
  upsertComposeStack,
  type ComposeActionKind,
  type ComposeDeployLogDto,
  type ComposeDeployStatus,
  type ComposeEnvEntryInput,
  type ComposeEnvUpdateMode,
  type ComposeServiceStatus,
} from '@/api/dockerOps';
import type { HostSummaryDto } from '@/api/hosts';
import type { ContainerRegistryDto } from '@/api/registries';
import {
  MAX_COMPOSE_YAML_BYTES,
  getDockerStack,
  normalizeSortedRegistryIds,
  validateDockerResourceName,
  type DockerStackDto,
} from '@/api/workloads';
import { useSseStream } from '@/composables/useSseStream';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CodeEditor from '@/components/common/CodeEditor.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import LiveStreamTerminal from '@/components/common/LiveStreamTerminal.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import { CODE_LANGUAGE } from '@/utils/codeTokenizer';
import {
  formatBytes,
  formatRelativeTime,
  formatUtcTimestamp,
  isAbortError,
  truncateDigest,
} from '@/utils/format';

interface EnvEditorRow {
  id: number;
  key: string;
  value: string;
  preserveExisting: boolean;
  revealed: boolean;
}

const STUDIO_TAB = { EDITOR: 'editor', LOG: 'log' } as const;
type StudioTab = (typeof STUDIO_TAB)[keyof typeof STUDIO_TAB];
const FOUR_EYES_CTX = { UPSERT: 'upsert', DOWN: 'down', UP: 'up' } as const;
type FourEyesCtx = (typeof FOUR_EYES_CTX)[keyof typeof FOUR_EYES_CTX];

const NODE_STATE = { ONLINE: 'online' } as const;
const SERVICE_STATE = { RUNNING: 'running' } as const;

const STACK_ACTION_BTNS: ReadonlyArray<{
  action: ComposeActionKind;
  label: string;
  testId: string;
  danger?: boolean;
}> = [
  { action: COMPOSE_ACTION.PULL, label: 'Pull Images', testId: 'compose-action-pull-btn' },
  { action: COMPOSE_ACTION.UP, label: 'Up', testId: 'compose-action-up-btn' },
  { action: COMPOSE_ACTION.PS, label: 'Live Status (Ps)', testId: 'compose-action-ps-btn' },
  { action: COMPOSE_ACTION.LOGS, label: 'Live Logs', testId: 'compose-action-logs-btn' },
  { action: COMPOSE_ACTION.DOWN, label: 'Down', testId: 'compose-action-down-btn', danger: true },
];

const ENV_MODE_OPTIONS: ReadonlyArray<{ mode: ComposeEnvUpdateMode; label: string; testId: string }> = [
  { mode: COMPOSE_ENV_MODE.KEEP, label: 'Keep Existing', testId: 'compose-env-mode-keep' },
  { mode: COMPOSE_ENV_MODE.REPLACE, label: 'Replace / Edit', testId: 'compose-env-mode-replace' },
  { mode: COMPOSE_ENV_MODE.CLEAR, label: 'Clear .env', testId: 'compose-env-mode-clear' },
];

const SAMPLE_COMPOSE_YAML = `services:
  web:
    image: nginx:1.27-alpine
    ports:
      - "8080:80"
    restart: unless-stopped
`;

const props = withDefaults(
  defineProps<{
    open: boolean;
    dockerNodes: HostSummaryDto[];
    registries: ContainerRegistryDto[];
    initialStack?: DockerStackDto | null;
    initialTab?: StudioTab;
    requireFourEyes?: boolean;
  }>(),
  {
    initialStack: null,
    initialTab: 'editor',
    requireFourEyes: false,
  },
);

const emit = defineEmits<{
  close: [];
  saved: [stack: DockerStackDto];
  'action-completed': [stackId: string];
  deleted: [stackId: string];
}>();

const app = useAppStore();
const auth = useAuthStore();
const uid = useId();
const titleId = `compose-studio-title-${uid}`;
const nameIdAttr = `compose-name-${uid}`;
const nodeIdAttr = `compose-node-${uid}`;
const rmVolId = `compose-rm-vol-${uid}`;
const rmFilesId = `compose-rm-files-${uid}`;

let nextEnvRowId = 1;
let deployLogEpoch = 0;
let reloadStackEpoch = 0;
let logController: AbortController | null = null;
let reloadController: AbortController | null = null;
let mutationController: AbortController | null = null;
let awaitingStepUp = false;

const activeTab = ref<StudioTab>(STUDIO_TAB.EDITOR);
const currentStack = ref<DockerStackDto | null>(null);
const targetNodeId = ref('');
const stackName = ref('');
const composeYaml = ref(SAMPLE_COMPOSE_YAML);
const selectedRegistryIds = ref<string[]>([]);

const envMode = ref<ComposeEnvUpdateMode>(COMPOSE_ENV_MODE.KEEP);
const envRows = ref<EnvEditorRow[]>([]);
const dotenvPaste = ref('');
const dotenvPasteRevealed = ref(false);
const existingEnvKeys = ref<string[]>([]);
const hasExistingEnv = ref(false);

const removeVolumesOnDown = ref(false);
const removeFilesOnDown = ref(false);
const approvalRequestId = ref('');
const serverRequiresFourEyes = ref(false);
const fourEyesCtx = ref<FourEyesCtx>(FOUR_EYES_CTX.UPSERT);
const fourEyesPayloadSha = ref<string | null>(null);

const submitting = ref(false);
const actionInFlight = ref<ComposeActionKind | null>(null);
const logLoading = ref(false);
const reloadLoading = ref(false);

const errorMessage = ref<string | null>(null);
const conflictMessage = ref<string | null>(null);
const noticeMessage = ref<string | null>(null);

const deployLogInfo = ref<ComposeDeployLogDto | null>(null);
const liveOutputText = ref<string | null>(null);
const liveOutputTruncated = ref(false);
const liveServices = ref<ComposeServiceStatus[]>([]);
const streamingServiceName = ref<string | null>(null);
const serviceLogStream = useSseStream();

function pickDefaultNodeId(nodes: HostSummaryDto[]): string {
  const online = nodes.find((n) => n.status === NODE_STATE.ONLINE || n.tunnel_connected);
  return online?.id ?? nodes[0]?.id ?? '';
}

const isEditingExisting = computed(() => Boolean(currentStack.value?.id));
const lineCount = computed(() => Math.max(1, composeYaml.value.split('\n').length));
const yamlBytes = computed(() => new TextEncoder().encode(composeYaml.value).byteLength);
const exceedsYamlCap = computed(() => yamlBytes.value > MAX_COMPOSE_YAML_BYTES);
const isMutating = computed(() => submitting.value || actionInFlight.value !== null);

const effectiveDeployStatus = computed<ComposeDeployStatus | null>(
  () => deployLogInfo.value?.last_deploy_status ?? currentStack.value?.last_deploy_status ?? null,
);
const effectiveDeployedAt = computed<string | null>(
  () => deployLogInfo.value?.last_deployed_at ?? currentStack.value?.last_deployed_at ?? null,
);
const effectiveLogOutput = computed(
  () => liveOutputText.value ?? deployLogInfo.value?.last_deploy_log ?? '',
);
const showFourEyesBar = computed(
  () =>
    serverRequiresFourEyes.value ||
    (props.requireFourEyes && isEditingExisting.value && removeVolumesOnDown.value),
);
const effectiveFourEyesAction = computed(() =>
  fourEyesCtx.value === FOUR_EYES_CTX.DOWN ||
  (!serverRequiresFourEyes.value && removeVolumesOnDown.value && isEditingExisting.value)
    ? ACTION_DOCKER_STACK_REMOVE_VOLUMES
    : ACTION_DOCKER_STACK_BIND_MOUNT,
);
const effectiveFourEyesTargetId = computed(() => {
  if (serverRequiresFourEyes.value && fourEyesCtx.value === FOUR_EYES_CTX.UPSERT) {
    return `${targetNodeId.value}:${stackName.value.trim()}`;
  }
  return currentStack.value?.id ?? `${targetNodeId.value}:${stackName.value.trim()}`;
});
const effectiveFourEyesPayload = computed<Record<string, unknown> | null>(() => {
  if (effectiveFourEyesAction.value === ACTION_DOCKER_STACK_REMOVE_VOLUMES && currentStack.value) {
    return buildComposeDownVolumesApprovalPayload({
      nodeId: currentStack.value.node_id,
      stackId: currentStack.value.id,
      specSha256: currentStack.value.spec_sha256,
      removeFiles: removeFilesOnDown.value,
    });
  }
  return null;
});

function wipeSecretDrafts(): void {
  envRows.value = [];
  dotenvPaste.value = '';
  dotenvPasteRevealed.value = false;
}

function cancelDeployLogFetch(): void {
  deployLogEpoch += 1;
  logController?.abort();
  logController = null;
  logLoading.value = false;
}

function deployStatusBadgeClass(st: ComposeDeployStatus | null): string {
  if (st === COMPOSE_DEPLOY_STATUS.SUCCEEDED) return 'badge-teal';
  if (st === COMPOSE_DEPLOY_STATUS.RUNNING) return 'badge-amber';
  if (st === COMPOSE_DEPLOY_STATUS.FAILED) return 'badge-rose';
  return 'badge-neutral';
}

function toggleRegistry(id: string): void {
  if (selectedRegistryIds.value.includes(id)) {
    selectedRegistryIds.value = selectedRegistryIds.value.filter((x) => x !== id);
  } else {
    selectedRegistryIds.value = [...selectedRegistryIds.value, id];
  }
}

function seedReplaceEnvRowsFromExisting(): void {
  if (envRows.value.length > 0) return;
  if (existingEnvKeys.value.length === 0) return;
  envRows.value = existingEnvKeys.value.map((key) => ({
    id: nextEnvRowId++,
    key,
    value: '',
    preserveExisting: true,
    revealed: false,
  }));
}

function selectEnvMode(mode: ComposeEnvUpdateMode): void {
  envMode.value = mode;
  if (mode === COMPOSE_ENV_MODE.REPLACE) {
    seedReplaceEnvRowsFromExisting();
  }
}

function addEnvRow(): void {
  envRows.value = [
    ...envRows.value,
    { id: nextEnvRowId++, key: '', value: '', preserveExisting: false, revealed: false },
  ];
}

function removeEnvRow(id: number): void {
  envRows.value = envRows.value.filter((r) => r.id !== id);
}

function toggleDotenvPasteReveal(): void {
  dotenvPasteRevealed.value = !dotenvPasteRevealed.value;
}

function handleEnvValueInput(row: EnvEditorRow): void {
  if (row.value) {
    row.preserveExisting = false;
  }
}

function openDeployLogTab(): void {
  activeTab.value = STUDIO_TAB.LOG;
  if (currentStack.value?.id && !deployLogInfo.value && !liveOutputText.value) {
    void fetchDeployLog(currentStack.value.id);
  }
}

function applyDotenvPaste(): void {
  const parsed = parseDotenvLines(dotenvPaste.value);
  if (parsed.error) {
    errorMessage.value = parsed.error;
    return;
  }
  if (parsed.entries.length === 0) return;
  errorMessage.value = null;
  const byKey = new Map<string, EnvEditorRow>();
  for (const row of envRows.value) {
    if (row.key.trim()) byKey.set(row.key.trim(), row);
  }
  for (const entry of parsed.entries) {
    byKey.set(entry.key, {
      id: nextEnvRowId++,
      key: entry.key,
      value: entry.value ?? '',
      preserveExisting: false,
      revealed: false,
    });
  }
  envRows.value = Array.from(byKey.values());
  dotenvPaste.value = '';
}

function cancelStepUpIfWaiting(): void {
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
}

async function fetchDeployLog(stackId: string): Promise<void> {
  const myEpoch = ++deployLogEpoch;
  logController?.abort();
  const ctrl = new AbortController();
  logController = ctrl;
  logLoading.value = true;
  try {
    const res = await getComposeDeployLog(stackId, { signal: ctrl.signal });
    if (myEpoch !== deployLogEpoch || ctrl.signal.aborted) return;
    deployLogInfo.value = res.data;
    existingEnvKeys.value = Array.isArray(res.data.env_keys) ? res.data.env_keys : [];
    hasExistingEnv.value = Boolean(res.data.has_env);
    liveOutputText.value = null;
  } catch (err) {
    if (isAbortError(err) || myEpoch !== deployLogEpoch) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to load Compose deploy log.';
  } finally {
    if (myEpoch === deployLogEpoch) {
      logLoading.value = false;
    }
  }
}

async function reloadLatestStack(): Promise<void> {
  const sid = currentStack.value?.id;
  if (!sid || reloadLoading.value) return;
  const myEpoch = ++reloadStackEpoch;
  reloadController?.abort();
  const ctrl = new AbortController();
  reloadController = ctrl;
  reloadLoading.value = true;
  errorMessage.value = null;
  try {
    const res = await getDockerStack(sid, false, ctrl.signal);
    if (myEpoch !== reloadStackEpoch || ctrl.signal.aborted) return;
    currentStack.value = res.data;
    targetNodeId.value = res.data.node_id;
    stackName.value = res.data.name;
    composeYaml.value = res.data.compose_yaml;
    existingEnvKeys.value = Array.isArray(res.data.env_keys) ? res.data.env_keys : [];
    hasExistingEnv.value = Boolean(res.data.has_env);
    conflictMessage.value = null;
    noticeMessage.value = `Reloaded latest stack "${res.data.name}" (sha:${truncateDigest(res.data.spec_sha256, 10)}).`;
    emit('saved', res.data);
    void fetchDeployLog(sid);
  } catch (err) {
    if (isAbortError(err) || myEpoch !== reloadStackEpoch) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to reload latest stack.';
  } finally {
    if (myEpoch === reloadStackEpoch) {
      reloadLoading.value = false;
    }
  }
}

function buildEnvEntriesOrError(): { entries: ComposeEnvEntryInput[]; error: string | null } {
  if (envMode.value !== COMPOSE_ENV_MODE.REPLACE) {
    return { entries: [], error: null };
  }
  const entries: ComposeEnvEntryInput[] = [];
  const seen = new Set<string>();
  for (const row of envRows.value) {
    const key = row.key.trim();
    if (!key && !row.value) continue;
    if (!key) return { entries: [], error: '.env variable key cannot be empty.' };
    if (seen.has(key)) return { entries: [], error: `Duplicate .env variable key "${key}".` };
    seen.add(key);
    entries.push({
      key,
      value: row.preserveExisting && !row.value ? null : row.value,
    });
  }
  return { entries, error: null };
}

async function handleUpsert(deploy: boolean): Promise<void> {
  if (isMutating.value) return;
  if (!targetNodeId.value) {
    errorMessage.value = 'Select a target Docker host.';
    return;
  }
  const nameErr = validateDockerResourceName(stackName.value, 'Stack name');
  if (nameErr) {
    errorMessage.value = nameErr;
    return;
  }
  if (!composeYaml.value.trim()) {
    errorMessage.value = 'Compose YAML cannot be empty.';
    return;
  }
  if (exceedsYamlCap.value) {
    errorMessage.value = `Compose YAML exceeds ${formatBytes(MAX_COMPOSE_YAML_BYTES)} limit.`;
    return;
  }
  const envBuilt = buildEnvEntriesOrError();
  if (envBuilt.error) {
    errorMessage.value = envBuilt.error;
    return;
  }
  const approvalErr = validateOptionalApprovalUuid(approvalRequestId.value);
  if (approvalErr) {
    errorMessage.value = approvalErr;
    return;
  }

  submitting.value = true;
  errorMessage.value = null;
  conflictMessage.value = null;
  noticeMessage.value = null;
  cancelDeployLogFetch();
  mutationController?.abort();
  const ctrl = new AbortController();
  mutationController = ctrl;

  try {
    const res = await upsertComposeStack(
      {
        node_id: targetNodeId.value,
        name: stackName.value.trim(),
        compose_yaml: composeYaml.value,
        env_mode: envMode.value,
        env_entries: envBuilt.entries,
        deploy,
        registry_ids: normalizeSortedRegistryIds(selectedRegistryIds.value),
      },
      undefined,
      {
        approvalRequestId: approvalRequestId.value.trim() || undefined,
        signal: ctrl.signal,
      },
    );
    if (ctrl.signal.aborted) return;
    cancelDeployLogFetch();

    currentStack.value = res.data.stack;
    existingEnvKeys.value = Array.isArray(res.data.stack.env_keys) ? res.data.stack.env_keys : [];
    hasExistingEnv.value = Boolean(res.data.stack.has_env);
    envMode.value = COMPOSE_ENV_MODE.KEEP;
    wipeSecretDrafts();
    approvalRequestId.value = '';
    serverRequiresFourEyes.value = false;
    fourEyesPayloadSha.value = null;

    deployLogInfo.value = {
      id: res.data.stack.id,
      name: res.data.stack.name,
      stack_kind: res.data.stack.stack_kind ?? DOCKER_STACK_KIND.COMPOSE_YAML,
      status: res.data.stack.status,
      last_deploy_status: res.data.result?.status ?? res.data.stack.last_deploy_status ?? null,
      last_deploy_log: res.data.result?.output ?? deployLogInfo.value?.last_deploy_log ?? null,
      last_deployed_at: res.data.stack.last_deployed_at ?? null,
      env_keys: existingEnvKeys.value,
      has_env: hasExistingEnv.value,
    };

    if (res.data.result) {
      liveOutputText.value = res.data.result.output;
      liveOutputTruncated.value = Boolean(res.data.result.truncated);
      liveServices.value = res.data.result.services ?? [];
      activeTab.value = STUDIO_TAB.LOG;
      noticeMessage.value = `Saved & deployed "${res.data.stack.name}" (${res.data.result.status}, exit ${res.data.result.exit_code}).`;
    } else {
      noticeMessage.value = `Saved Compose draft "${res.data.stack.name}" (${res.data.validation.service_names.length} services validated).`;
    }
    emit('saved', res.data.stack);
  } catch (err) {
    if (isAbortError(err)) return;
    if (err instanceof ApiError && (err.status === 409 || err.code === 'CONFLICT')) {
      conflictMessage.value =
        err.message ||
        'Stack was modified concurrently or is locked by an active deployment. Reload latest before saving.';
    } else {
      if (isFourEyesApprovalRequiredError(err)) {
        fourEyesCtx.value = FOUR_EYES_CTX.UPSERT;
        fourEyesPayloadSha.value =
          err instanceof ApiError && typeof err.details?.payload_sha256 === 'string'
            ? err.details.payload_sha256
            : null;
        serverRequiresFourEyes.value = true;
      }
      errorMessage.value = err instanceof Error ? err.message : 'Compose stack operation failed.';
    }
  } finally {
    if (mutationController === ctrl) {
      mutationController = null;
      submitting.value = false;
    }
  }
}

async function handleStackAction(
  action: ComposeActionKind,
  serviceName?: string,
): Promise<void> {
  const sid = currentStack.value?.id;
  if (!sid || isMutating.value) return;
  if (action === COMPOSE_ACTION.DOWN && removeVolumesOnDown.value && !auth.isAdmin) {
    errorMessage.value = 'Admin role is required when removing Compose stack volumes.';
    return;
  }
  const approvalErr = validateOptionalApprovalUuid(approvalRequestId.value);
  if (approvalErr) {
    errorMessage.value = approvalErr;
    return;
  }

  actionInFlight.value = action;
  errorMessage.value = null;
  conflictMessage.value = null;
  noticeMessage.value = null;
  serviceLogStream.stop();
  streamingServiceName.value = null;
  cancelDeployLogFetch();
  mutationController?.abort();
  const ctrl = new AbortController();
  mutationController = ctrl;

  try {
    let stepUpToken: string | undefined;
    if (action === COMPOSE_ACTION.DOWN && removeVolumesOnDown.value && !auth.canUseSoloStepUp) {
      awaitingStepUp = true;
      try {
        const tok = await app.requestStepUp({
          actionSummary: `Compose Down & Remove Volumes (${stackName.value.trim()})`,
          resourceId: sid,
          action: ACTION_DOCKER_STACK_REMOVE_VOLUMES,
          targetId: sid,
        });
        if (!tok) return;
        stepUpToken = tok;
      } finally {
        awaitingStepUp = false;
      }
    }

    const res = await runComposeStackAction(
      sid,
      action,
      {
        ...(serviceName?.trim() ? { service: serviceName.trim() } : {}),
        ...(action === COMPOSE_ACTION.LOGS ? { tail_lines: DEFAULT_COMPOSE_LOG_TAIL_LINES } : {}),
        ...(action === COMPOSE_ACTION.DOWN
          ? {
              remove_volumes: removeVolumesOnDown.value,
              remove_files: removeFilesOnDown.value,
            }
          : {}),
        ...(action === COMPOSE_ACTION.UP || action === COMPOSE_ACTION.PULL
          ? { registry_ids: normalizeSortedRegistryIds(selectedRegistryIds.value) }
          : {}),
      },
      stepUpToken,
      {
        approvalRequestId: approvalRequestId.value.trim() || undefined,
        signal: ctrl.signal,
      },
    );
    if (ctrl.signal.aborted) return;
    cancelDeployLogFetch();

    liveOutputText.value = res.data.output;
    liveOutputTruncated.value = Boolean(res.data.truncated);
    if (res.data.services && res.data.services.length > 0) {
      liveServices.value = res.data.services;
    }
    activeTab.value = STUDIO_TAB.LOG;
    const svcScope = serviceName?.trim() ? ` [${serviceName.trim()}]` : '';
    noticeMessage.value = `Compose ${action}${svcScope} finished (${res.data.status}, exit ${res.data.exit_code}, ${res.data.duration_ms}ms).`;

    if (
      action === COMPOSE_ACTION.DOWN &&
      removeFilesOnDown.value &&
      res.data.status === COMPOSE_DEPLOY_STATUS.SUCCEEDED
    ) {
      emit('deleted', sid);
      emit('close');
      return;
    }
    if (action !== COMPOSE_ACTION.PS && action !== COMPOSE_ACTION.LOGS) {
      if (currentStack.value) {
        deployLogInfo.value = {
          id: currentStack.value.id,
          name: currentStack.value.name,
          stack_kind: currentStack.value.stack_kind ?? DOCKER_STACK_KIND.COMPOSE_YAML,
          status: currentStack.value.status,
          last_deploy_status: res.data.status,
          last_deploy_log: res.data.output,
          last_deployed_at: new Date().toISOString(),
          env_keys: existingEnvKeys.value,
          has_env: hasExistingEnv.value,
        };
      }
      approvalRequestId.value = '';
      serverRequiresFourEyes.value = false;
      fourEyesPayloadSha.value = null;
      emit('action-completed', sid);
    }
  } catch (err) {
    if (isAbortError(err)) return;
    if (err instanceof ApiError && (err.status === 409 || err.code === 'CONFLICT')) {
      conflictMessage.value =
        err.message ||
        'Stack spec changed concurrently or is busy. Reload latest stack before retrying.';
    } else {
      if (isFourEyesApprovalRequiredError(err)) {
        fourEyesCtx.value =
          action === COMPOSE_ACTION.DOWN && removeVolumesOnDown.value
            ? FOUR_EYES_CTX.DOWN
            : FOUR_EYES_CTX.UP;
        fourEyesPayloadSha.value =
          err instanceof ApiError && typeof err.details?.payload_sha256 === 'string'
            ? err.details.payload_sha256
            : null;
        serverRequiresFourEyes.value = true;
      }
      errorMessage.value = err instanceof Error ? err.message : `Compose ${action} failed.`;
    }
  } finally {
    if (mutationController === ctrl) {
      mutationController = null;
      actionInFlight.value = null;
    }
  }
}

function handleStreamServiceLogs(serviceName: string): void {
  const sid = currentStack.value?.id;
  if (!sid || !serviceName.trim()) return;
  streamingServiceName.value = serviceName.trim();
  activeTab.value = STUDIO_TAB.LOG;
  void serviceLogStream.start({
    url: buildComposeActionStreamUrl(sid),
    method: 'POST',
    body: {
      action: COMPOSE_ACTION.LOGS,
      service: serviceName.trim(),
      tail_lines: DEFAULT_COMPOSE_LOG_TAIL_LINES,
    },
  });
}

function stopServiceLogStream(): void {
  serviceLogStream.stop();
}

function handleClose(): void {
  if (isMutating.value) return;
  serviceLogStream.stop();
  streamingServiceName.value = null;
  cancelDeployLogFetch();
  reloadController?.abort();
  mutationController?.abort();
  cancelStepUpIfWaiting();
  wipeSecretDrafts();
  emit('close');
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open && !isMutating.value && !app.stepUpPrompt) {
    event.preventDefault();
    handleClose();
  }
}

watch(
  [() => props.open, () => props.initialStack?.id, () => props.initialTab],
  ([isOpen]) => {
    deployLogEpoch += 1;
    reloadStackEpoch += 1;
    logController?.abort();
    reloadController?.abort();
    mutationController?.abort();
    if (isOpen) {
      currentStack.value = props.initialStack ?? null;
      activeTab.value = props.initialTab ?? STUDIO_TAB.EDITOR;
      if (props.initialStack) {
        targetNodeId.value = props.initialStack.node_id;
        stackName.value = props.initialStack.name;
        composeYaml.value = props.initialStack.compose_yaml;
        existingEnvKeys.value = Array.isArray(props.initialStack.env_keys)
          ? [...props.initialStack.env_keys]
          : [];
        hasExistingEnv.value = Boolean(props.initialStack.has_env);
        void fetchDeployLog(props.initialStack.id);
      } else {
        targetNodeId.value = pickDefaultNodeId(props.dockerNodes);
        stackName.value = '';
        composeYaml.value = SAMPLE_COMPOSE_YAML;
        existingEnvKeys.value = [];
        hasExistingEnv.value = false;
        deployLogInfo.value = null;
      }
      selectedRegistryIds.value = [];
      envMode.value = COMPOSE_ENV_MODE.KEEP;
      wipeSecretDrafts();
      removeVolumesOnDown.value = false;
      removeFilesOnDown.value = false;
      approvalRequestId.value = '';
      serverRequiresFourEyes.value = false;
      fourEyesCtx.value = FOUR_EYES_CTX.UPSERT;
      fourEyesPayloadSha.value = null;
      errorMessage.value = null;
      conflictMessage.value = null;
      noticeMessage.value = null;
      liveOutputText.value = null;
      liveOutputTruncated.value = false;
      liveServices.value = [];
      serviceLogStream.reset();
      streamingServiceName.value = null;
      window.addEventListener('keydown', onKeydown);
    } else {
      window.removeEventListener('keydown', onKeydown);
      serviceLogStream.stop();
      streamingServiceName.value = null;
      cancelStepUpIfWaiting();
      wipeSecretDrafts();
    }
  },
  { immediate: true },
);

watch(
  () => removeVolumesOnDown.value,
  (rmVol) => {
    if (!rmVol && fourEyesCtx.value === FOUR_EYES_CTX.DOWN) {
      serverRequiresFourEyes.value = false;
      fourEyesPayloadSha.value = null;
      fourEyesCtx.value = FOUR_EYES_CTX.UPSERT;
    }
  },
);

watch(
  () => auth.workspaceId,
  () => {
    cancelDeployLogFetch();
    reloadStackEpoch += 1;
    reloadController?.abort();
    mutationController?.abort();
    cancelStepUpIfWaiting();
    wipeSecretDrafts();
  },
);

onBeforeUnmount(() => {
  wipeSecretDrafts();
});

onUnmounted(() => {
  cancelDeployLogFetch();
  reloadStackEpoch += 1;
  window.removeEventListener('keydown', onKeydown);
  reloadController?.abort();
  mutationController?.abort();
  cancelStepUpIfWaiting();
  wipeSecretDrafts();
});
</script>

<template>
  <Teleport to="body">
    <div
      v-if="open"
      class="modal-backdrop z-100"
      data-testid="compose-studio-modal"
      @click.self="handleClose"
    >
      <section class="modal-dialog studio-dialog" role="dialog" aria-modal="true" :aria-labelledby="titleId">
        <header class="modal-head">
          <div class="head-meta">
            <div class="title-row">
              <BaseIcon name="layers" :size="16" />
              <h2 :id="titleId" class="modal-title">
                {{ isEditingExisting ? `Compose Studio · ${currentStack?.name}` : 'New Compose Stack (Studio)' }}
              </h2>
              <span class="badge badge-sky font-mono">compose v2</span>
              <span
                v-if="effectiveDeployStatus"
                class="badge font-mono"
                :class="deployStatusBadgeClass(effectiveDeployStatus)"
                data-testid="compose-deploy-status-badge"
              >
                {{ effectiveDeployStatus }}
              </span>
            </div>
            <div class="sub-row font-mono">
              <template v-if="currentStack">
                <span>sha:{{ truncateDigest(currentStack.spec_sha256, 12) }}</span>
                <CopyButton :value="currentStack.spec_sha256" size="xs" aria-label="Copy spec SHA-256" />
                <span v-if="effectiveDeployedAt" :title="formatUtcTimestamp(effectiveDeployedAt)">
                  · deployed {{ formatRelativeTime(effectiveDeployedAt) }}
                </span>
              </template>
              <span v-else>Shell-free Docker Compose v2 YAML + envelope-encrypted .env vault</span>
            </div>
          </div>
          <button
            type="button"
            class="btn btn-ghost icon-btn"
            aria-label="Close Compose Studio"
            :disabled="isMutating"
            @click="handleClose"
          >
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div
          v-if="conflictMessage"
          class="conflict-banner"
          role="alert"
          data-testid="compose-studio-conflict-banner"
        >
          <BaseIcon name="alert-triangle" :size="16" />
          <div class="conflict-copy">
            <strong>Conflict Detected (409)</strong>
            <span>{{ conflictMessage }}</span>
          </div>
          <button
            v-if="isEditingExisting"
            type="button"
            class="btn btn-secondary btn-xs"
            data-testid="compose-studio-reload-btn"
            :disabled="reloadLoading || isMutating"
            @click="reloadLatestStack"
          >
            <span v-if="reloadLoading" class="spinner" aria-hidden="true" />
            <BaseIcon v-else name="refresh" :size="12" />
            <span>Reload Latest</span>
          </button>
        </div>

        <div v-if="errorMessage" class="alert-banner" role="alert" data-testid="compose-studio-error">
          <BaseIcon name="alert-circle" :size="15" />
          <span>{{ errorMessage }}</span>
        </div>

        <div v-if="noticeMessage" class="notice-banner" role="status" data-testid="compose-studio-notice">
          <span>{{ noticeMessage }}</span>
          <button type="button" class="btn btn-ghost btn-xs" @click="noticeMessage = null">Dismiss</button>
        </div>

        <div class="studio-toolbar">
          <div class="segmented-control" role="tablist" aria-label="Compose Studio panels">
            <button
              type="button"
              role="tab"
              class="segmented-btn"
              :class="{ 'is-active': activeTab === STUDIO_TAB.EDITOR }"
              :aria-selected="activeTab === STUDIO_TAB.EDITOR"
              data-testid="compose-tab-editor"
              @click="activeTab = STUDIO_TAB.EDITOR"
            >
              YAML &amp; .env Vault
            </button>
            <button
              type="button"
              role="tab"
              class="segmented-btn"
              :class="{ 'is-active': activeTab === STUDIO_TAB.LOG }"
              :aria-selected="activeTab === STUDIO_TAB.LOG"
              data-testid="compose-tab-log"
              @click="openDeployLogTab"
            >
              Deploy Log &amp; Services
            </button>
          </div>

          <div class="action-bar">
            <template v-if="isEditingExisting">
              <button
                v-for="act in STACK_ACTION_BTNS"
                :key="act.action"
                type="button"
                class="btn btn-xs"
                :class="act.danger ? 'btn-danger' : 'btn-secondary'"
                :data-testid="act.testId"
                :disabled="isMutating"
                @click="handleStackAction(act.action)"
              >
                {{ act.label }}
              </button>
            </template>
          </div>
        </div>

        <!-- Panel 1: Editor + Encrypted .env Vault -->
        <div v-if="activeTab === STUDIO_TAB.EDITOR" class="studio-body">
          <div class="grid-two">
            <div class="field-group">
              <label :for="nameIdAttr" class="field-label">Stack Name</label>
              <input :id="nameIdAttr" v-model="stackName" type="text" class="input font-mono" placeholder="e.g. edge-stack" data-testid="compose-stack-name-input" :disabled="isMutating || isEditingExisting" />
            </div>
            <div class="field-group">
              <label :for="nodeIdAttr" class="field-label">Target Docker Host</label>
              <select :id="nodeIdAttr" v-model="targetNodeId" class="select" data-testid="compose-node-select" :disabled="isMutating || isEditingExisting">
                <option v-for="n in dockerNodes" :key="n.id" :value="n.id">
                  {{ n.hostname }} ({{ n.tunnel_connected ? 'online' : n.status }})
                </option>
              </select>
            </div>
          </div>

          <div v-if="registries.length > 0" class="reg-row">
            <span class="field-label">Private Registries:</span>
            <label v-for="reg in registries" :key="reg.id" class="reg-pill">
              <input type="checkbox" :checked="selectedRegistryIds.includes(reg.id)" :disabled="isMutating" @change="toggleRegistry(reg.id)" />
              <span>{{ reg.name }}</span>
              <span class="sub-copy font-mono">({{ reg.server_address }})</span>
            </label>
          </div>

          <div class="editor-head">
            <span class="field-label">docker-compose.yml</span>
            <span class="sub-copy font-mono" :class="{ 'text-danger': exceedsYamlCap }">
              {{ formatBytes(yamlBytes) }} / {{ formatBytes(MAX_COMPOSE_YAML_BYTES) }} · {{ lineCount }} lines
            </span>
          </div>

          <CodeEditor
            v-model="composeYaml"
            :language="CODE_LANGUAGE.YAML"
            :disabled="isMutating"
            textarea-test-id="compose-yaml-textarea"
            gutter-test-id="compose-yaml-gutter"
            aria-label="Docker Compose YAML editor"
            min-height="280px"
            max-height="38vh"
            @save="handleUpsert(false)"
          />

          <!-- Encrypted .env Vault Section -->
          <section class="vault-card" data-testid="compose-env-vault">
            <div class="vault-head">
              <div class="title-row">
                <BaseIcon name="lock" :size="14" />
                <span class="field-label">Encrypted .env Vault</span>
                <span class="sub-copy">Values are write-only (envelope encrypted at rest; plaintext never returned)</span>
              </div>
              <div class="segmented-control" role="group" aria-label=".env update mode">
                <button
                  v-for="opt in ENV_MODE_OPTIONS"
                  :key="opt.mode"
                  type="button"
                  class="segmented-btn"
                  :class="{ 'is-active': envMode === opt.mode }"
                  :data-testid="opt.testId"
                  :disabled="isMutating"
                  @click="selectEnvMode(opt.mode)"
                >
                  {{ opt.label }}
                </button>
              </div>
            </div>

            <div class="env-keys-strip">
              <span class="sub-copy">Stored keys ({{ existingEnvKeys.length }}):</span>
              <span v-if="!hasExistingEnv && existingEnvKeys.length === 0" class="sub-copy">None stored</span>
              <span v-for="k in existingEnvKeys" :key="k" class="badge badge-neutral font-mono">{{ k }}</span>
            </div>

            <div v-if="envMode === COMPOSE_ENV_MODE.REPLACE" class="env-editor-body">
              <div v-for="(row, idx) in envRows" :key="row.id" class="env-edit-row">
                <input v-model="row.key" type="text" class="input input-sm font-mono" placeholder="VAR_NAME" :aria-label="`.env key ${idx + 1}`" :data-testid="`compose-env-key-${idx}`" :disabled="isMutating" />
                <div class="secret-wrap">
                  <input v-model="row.value" :type="row.revealed ? 'text' : 'password'" class="input input-sm font-mono" :placeholder="row.preserveExisting ? 'Unchanged (type to overwrite)' : 'Secret value'" autocomplete="off" :aria-label="`.env value ${idx + 1}`" :data-testid="`compose-env-val-${idx}`" :disabled="isMutating" @input="handleEnvValueInput(row)" />
                  <button type="button" class="btn btn-ghost icon-btn" :aria-label="row.revealed ? 'Hide value' : 'Show value'" @click="row.revealed = !row.revealed">
                    <BaseIcon :name="row.revealed ? 'eye-off' : 'eye'" :size="13" />
                  </button>
                </div>
                <button type="button" class="btn btn-ghost icon-btn" aria-label="Remove .env entry" :disabled="isMutating" @click="removeEnvRow(row.id)">
                  <BaseIcon name="trash" :size="13" />
                </button>
              </div>

              <div class="env-actions-row">
                <button type="button" class="btn btn-secondary btn-xs" data-testid="compose-env-add-btn" :disabled="isMutating" @click="addEnvRow">
                  <BaseIcon name="plus" :size="12" />
                  <span>Add Variable</span>
                </button>
                <div class="paste-inline">
                  <input v-model="dotenvPaste" :type="dotenvPasteRevealed ? 'text' : 'password'" autocomplete="off" class="input input-sm font-mono" placeholder="Quick import KEY=VALUE..." aria-label="Quick import dotenv line" data-testid="compose-env-paste-input" :disabled="isMutating" />
                  <button type="button" class="btn btn-ghost icon-btn" data-testid="compose-env-paste-toggle" :aria-label="dotenvPasteRevealed ? 'Hide import line' : 'Show import line'" @click="toggleDotenvPasteReveal">
                    <BaseIcon :name="dotenvPasteRevealed ? 'eye-off' : 'eye'" :size="13" />
                  </button>
                  <button type="button" class="btn btn-secondary btn-xs" :disabled="isMutating || !dotenvPaste.trim()" @click="applyDotenvPaste">
                    Import
                  </button>
                </div>
              </div>
            </div>
          </section>

          <div v-if="isEditingExisting" class="down-options-row">
            <label :for="rmVolId" class="check-row">
              <input :id="rmVolId" v-model="removeVolumesOnDown" type="checkbox" class="ui-switch" data-testid="compose-down-remove-volumes-checkbox" :disabled="isMutating" />
              <span>Down: remove named volumes (Admin)</span>
            </label>
            <label :for="rmFilesId" class="check-row">
              <input :id="rmFilesId" v-model="removeFilesOnDown" type="checkbox" class="ui-switch" data-testid="compose-down-remove-files-checkbox" :disabled="isMutating" />
              <span>Down: remove stack &amp; project files</span>
            </label>
          </div>

          <FourEyesApprovalBar
            v-if="showFourEyesBar"
            v-model="approvalRequestId"
            :action-kind="effectiveFourEyesAction"
            :target-id="effectiveFourEyesTargetId"
            :target-label="stackName.trim() || 'compose-stack'"
            :payload="effectiveFourEyesPayload"
            :payload-sha256="fourEyesPayloadSha"
            :mandatory="serverRequiresFourEyes || removeVolumesOnDown"
            input-test-id="compose-approval-input"
            queue-btn-test-id="compose-request-approval-btn"
            :disabled="isMutating"
          />
        </div>

        <!-- Panel 2: Deploy Log & Live Services -->
        <div v-else class="studio-body">
          <div class="log-head">
            <span class="field-label">Deploy Log &amp; Runtime Output</span>
            <button
              v-if="currentStack?.id"
              type="button"
              class="btn btn-secondary btn-xs"
              data-testid="compose-refresh-log-btn"
              :disabled="isMutating"
              @click="fetchDeployLog(currentStack.id)"
            >
              <span v-if="logLoading" class="spinner" aria-hidden="true" />
              <BaseIcon v-else name="refresh" :size="12" />
              <span>Refresh Deploy Log</span>
            </button>
          </div>

          <div v-if="liveServices.length > 0" class="services-strip" data-testid="compose-services-list">
            <div v-for="svc in liveServices" :key="svc.service" class="svc-pill">
              <StatusDot
                :status="svc.state"
                :variant="svc.state.toLowerCase() === SERVICE_STATE.RUNNING ? 'online' : 'auto'"
                :label="svc.service"
              />
              <span class="sub-copy font-mono">{{ svc.status || svc.state }}</span>
              <span v-if="svc.health" class="badge badge-teal font-mono">{{ svc.health }}</span>
              <button
                type="button"
                class="btn btn-secondary btn-xs"
                :data-testid="`compose-svc-restart-${svc.service}`"
                :disabled="isMutating"
                @click="handleStackAction(COMPOSE_ACTION.RESTART, svc.service)"
              >
                Restart
              </button>
              <button
                type="button"
                class="btn btn-ghost btn-xs"
                :data-testid="`compose-svc-logs-${svc.service}`"
                :disabled="isMutating"
                @click="handleStreamServiceLogs(svc.service)"
              >
                Logs
              </button>
            </div>
          </div>

          <div v-if="streamingServiceName" class="svc-stream-box" data-testid="compose-svc-stream-panel">
            <div class="log-head">
              <span class="field-label font-mono">Live Service Logs · {{ streamingServiceName }}</span>
              <button
                v-if="serviceLogStream.isStreaming.value"
                type="button"
                class="btn btn-danger btn-xs"
                data-testid="compose-svc-stream-stop-btn"
                @click="stopServiceLogStream"
              >
                Stop Stream
              </button>
              <button
                v-else
                type="button"
                class="btn btn-ghost btn-xs"
                @click="streamingServiceName = null"
              >
                Dismiss
              </button>
            </div>
            <LiveStreamTerminal
              :title="`compose logs ${streamingServiceName}`"
              :state="serviceLogStream.state.value"
              :lines="serviceLogStream.lines.value"
              :evicted-lines="serviceLogStream.evictedLines.value"
              :auto-scroll="serviceLogStream.autoScroll.value"
              :error-message="serviceLogStream.errorMessage.value"
              max-height-class="sm"
              test-id="compose-svc-live-terminal"
              @toggle-auto-scroll="serviceLogStream.toggleAutoScroll()"
            />
          </div>

          <pre class="deploy-log-pane font-mono" data-testid="compose-deploy-log-output">{{
            effectiveLogOutput || (logLoading ? 'Loading deploy log...' : 'No deploy log recorded yet.')
          }}</pre>
          <span v-if="liveOutputTruncated" class="sub-copy">Output truncated at 256 KiB cap.</span>
        </div>

        <footer class="modal-actions">
          <button type="button" class="btn btn-secondary" :disabled="isMutating" @click="handleClose">
            Close
          </button>
          <button
            type="button"
            class="btn btn-secondary"
            data-testid="compose-save-draft-btn"
            :disabled="isMutating"
            @click="handleUpsert(false)"
          >
            Save Draft
          </button>
          <button
            type="button"
            class="btn btn-primary"
            data-testid="compose-save-deploy-btn"
            :disabled="isMutating"
            @click="handleUpsert(true)"
          >
            <span v-if="submitting" class="spinner" aria-hidden="true" />
            <span>{{ submitting ? 'Deploying...' : 'Save & Deploy (Up)' }}</span>
          </button>
        </footer>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.studio-dialog { width: min(980px, 96vw); max-height: 92vh; overflow-y: auto; display: flex; flex-direction: column; gap: 12px; }
.modal-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; }
.head-meta { display: flex; flex-direction: column; gap: 4px; min-width: 0; flex: 1; }
.title-row, .sub-row, .studio-toolbar, .action-bar, .env-keys-strip, .env-actions-row, .down-options-row, .reg-row, .log-head, .services-strip { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.studio-toolbar, .editor-head, .vault-head, .log-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.sub-row, .sub-copy { font-size: 11px; color: var(--text-muted); }
.text-danger { color: var(--color-status-offline); }
.studio-body { display: flex; flex-direction: column; gap: 12px; }
.grid-two { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.reg-pill { display: inline-flex; align-items: center; gap: 6px; padding: 4px 8px; border-radius: var(--rounded-sm); background-color: var(--surface-1); border: 1px solid var(--color-border-subtle); font-size: 12px; cursor: pointer; }
.svc-stream-box { display: flex; flex-direction: column; gap: 8px; }
.vault-card { display: flex; flex-direction: column; gap: 10px; padding: 12px; border-radius: var(--rounded-md); background-color: var(--surface-1); border: 1px solid var(--color-border-subtle); }
.env-editor-body { display: flex; flex-direction: column; gap: 8px; }
.env-edit-row { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1.4fr) auto; gap: 8px; align-items: center; }
.secret-wrap { display: flex; align-items: center; gap: 4px; min-width: 0; }
.paste-inline { display: flex; align-items: center; gap: 6px; flex: 1; min-width: 200px; }
.check-row { display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-caption); color: var(--text-secondary); cursor: pointer; }
.svc-pill { display: inline-flex; align-items: center; gap: 8px; padding: 6px 10px; border-radius: var(--rounded-md); background-color: var(--surface-1); border: 1px solid var(--color-border-subtle); }
.deploy-log-pane { margin: 0; padding: 12px; min-height: 220px; max-height: 46vh; overflow: auto; border-radius: var(--rounded-md); border: 1px solid var(--color-border-strong); background-color: var(--bg-terminal); color: var(--text-primary); font-size: 12px; line-height: 1.5; white-space: pre-wrap; word-break: break-word; }
.notice-banner { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.conflict-banner { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; padding: 10px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); font-size: var(--text-caption); }
.conflict-copy { display: flex; flex-direction: column; gap: 2px; flex: 1; min-width: 0; }
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; flex-wrap: wrap; padding-top: 10px; border-top: 1px solid var(--color-border-subtle); }
@media (max-width: 767.98px) {
  .grid-two, .env-edit-row { grid-template-columns: minmax(0, 1fr); }
}
</style>
