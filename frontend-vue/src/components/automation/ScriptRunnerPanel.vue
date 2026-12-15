<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, useId, watch } from 'vue';
import { APPROVAL_UUID_REGEX, NODE_LEASE_CAPABILITY } from '@/api/approvals';
import { sha256HexBytes, validateHostFilePathClient } from '@/api/hostFiles';
import type { HostSummaryDto } from '@/api/hosts';
import {
  ACTION_SCRIPT_RUN,
  DEFAULT_SCRIPT_TIMEOUT_SECS,
  MAX_SCRIPT_BODY_BYTES,
  MAX_SCRIPT_TIMEOUT_SECS,
  MIN_SCRIPT_TIMEOUT_SECS,
  SCRIPT_RUN_POLL_INTERVAL_MS,
  SCRIPT_SHELL,
  buildScriptRunApprovalPayload,
  cancelScriptRun,
  createScriptTemplate,
  deleteScriptTemplate,
  getScriptRun,
  isTerminalScriptRunStatus,
  listScriptRuns,
  listScriptTemplates,
  runHostScript,
  scriptRunStatusLabel,
  scriptRunStatusTone,
  validateScriptSpecClient,
  type ScriptRunDetailDto,
  type ScriptRunSummaryDto,
  type ScriptShellKind,
  type ScriptTemplateDto,
} from '@/api/scripts';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import AgentLeaseQuickBar from '@/components/common/AgentLeaseQuickBar.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import ScriptOutputCards from '@/components/automation/ScriptOutputCards.vue';
import ScriptTemplateScheduleModal from '@/components/automation/ScriptTemplateScheduleModal.vue';
import { formatBytes, formatRelativeTime, isAbortError, runtimeLabel } from '@/utils/format';

const SCRIPT_RUNNER_REQUIRED_CAPS = [NODE_LEASE_CAPABILITY.SCRIPT_RUNNER] as const;

const RUNTIME_FILTER = {
  ALL: 'all',
  BARE_METAL: 'bare_metal',
  DOCKER: 'docker',
  DOCKER_SWARM: 'docker_swarm',
  KUBERNETES: 'kubernetes',
} as const;
type RuntimeFilter = (typeof RUNTIME_FILTER)[keyof typeof RUNTIME_FILTER];

const HOST_STATE = {
  ONLINE: 'online',
} as const;

const props = defineProps<{
  hosts: HostSummaryDto[];
  isAdmin: boolean;
  workspaceId: string;
}>();

const app = useAppStore();
const auth = useAuthStore();
const uid = useId();
const nameInputId = `sr-name-${uid}`;
const shellSelectId = `sr-shell-${uid}`;
const cwdInputId = `sr-cwd-${uid}`;
const timeoutInputId = `sr-timeout-${uid}`;
const bodyInputId = `sr-body-${uid}`;
const runtimeFilterId = `sr-rt-${uid}`;

const runtimeFilter = ref<RuntimeFilter>(RUNTIME_FILTER.ALL);
const selectedNodeIds = ref<string[]>([]);
const activeTemplateId = ref<string | null>(null);
const scriptName = ref('');
const shell = ref<ScriptShellKind>(SCRIPT_SHELL.BASH);
const workingDir = ref('');
const timeoutSecs = ref<number>(DEFAULT_SCRIPT_TIMEOUT_SECS);
const scriptBody = ref('');
const scriptSha256 = ref<string | null>(null);
const approvalRequestId = ref('');

const templates = ref<ScriptTemplateDto[]>([]);
const recentRuns = ref<ScriptRunSummaryDto[]>([]);
const activeRun = ref<ScriptRunDetailDto | null>(null);
const loadingLists = ref(false);
const running = ref(false);
const savingTemplate = ref(false);
const busyTemplateId = ref<string | null>(null);
const schedulingTemplate = ref<ScriptTemplateDto | null>(null);
const cancelling = ref(false);
const canScheduleTemplates = computed(() => props.isAdmin && !auth.isCustomPolicyOnly);

function handleScheduleSaved(updated: ScriptTemplateDto): void {
  templates.value = templates.value.map((t) => (t.id === updated.id ? updated : t));
  actionNotice.value = updated.cron_enabled
    ? `Scheduled "${updated.name}" (${updated.cron_expr}).`
    : `Paused schedule on "${updated.name}".`;
}
const polling = ref(false);
const errorMessage = ref<string | null>(null);
const actionNotice = ref<string | null>(null);

let listController: AbortController | null = null;
let pollController: AbortController | null = null;
let runController: AbortController | null = null;
let inspectController: AbortController | null = null;
let pollTimer: ReturnType<typeof setTimeout> | null = null;
let pollEpoch = 0;
let runEpoch = 0;
let inspectEpoch = 0;
let shaEpoch = 0;
let awaitingStepUp = false;
let unmounted = false;

const filteredHosts = computed(() =>
  props.hosts.filter((h) =>
    runtimeFilter.value === RUNTIME_FILTER.ALL ? true : h.runtime_kind === runtimeFilter.value,
  ),
);

const readyHostsCount = computed(
  () =>
    filteredHosts.value.filter(
      (h) => h.status === HOST_STATE.ONLINE && Boolean(h.script_runner_enabled),
    ).length,
);

const firstLeaseNeededHost = computed(
  () =>
    props.hosts.find((h) => selectedNodeIds.value.includes(h.id) && h.script_runner_enabled === false) ??
    null,
);

const scriptByteLen = computed(() => new TextEncoder().encode(scriptBody.value).byteLength);

const validationError = computed(() =>
  validateScriptSpecClient({
    scriptBody: scriptBody.value,
    timeoutSecs: Math.trunc(Number(timeoutSecs.value)),
    workingDir: workingDir.value,
  }),
);

const inlineValidationError = computed<string | null>(() => {
  const timeoutVal = Math.trunc(Number(timeoutSecs.value));
  if (
    !Number.isInteger(timeoutVal) ||
    timeoutVal < MIN_SCRIPT_TIMEOUT_SECS ||
    timeoutVal > MAX_SCRIPT_TIMEOUT_SECS
  ) {
    return `Timeout must be an integer between ${MIN_SCRIPT_TIMEOUT_SECS} and ${MAX_SCRIPT_TIMEOUT_SECS} seconds.`;
  }
  const dir = workingDir.value.trim();
  if (dir) {
    const dirErr = validateHostFilePathClient(dir);
    if (dirErr) return dirErr;
  }
  if (scriptBody.value.includes('\0')) return 'Script body must not contain NUL bytes.';
  if (scriptByteLen.value > MAX_SCRIPT_BODY_BYTES) {
    return `Script body (${scriptByteLen.value} bytes) exceeds maximum ${MAX_SCRIPT_BODY_BYTES} bytes.`;
  }
  return null;
});

const approvalPayload = computed<Record<string, unknown> | null>(() => {
  if (!scriptSha256.value || selectedNodeIds.value.length === 0) return null;
  return buildScriptRunApprovalPayload({
    shell: shell.value,
    scriptSha256: scriptSha256.value,
    timeoutSecs: Math.trunc(Number(timeoutSecs.value) || DEFAULT_SCRIPT_TIMEOUT_SECS),
    workingDir: workingDir.value.trim() || null,
    nodeIds: selectedNodeIds.value,
  });
});

const needsFourEyesTicket = computed(
  () => !auth.canBypassFourEyes && !APPROVAL_UUID_REGEX.test(approvalRequestId.value.trim()),
);

const canRun = computed(
  () =>
    props.isAdmin &&
    !running.value &&
    selectedNodeIds.value.length > 0 &&
    validationError.value === null &&
    !needsFourEyesTicket.value,
);

function stopPolling(): void {
  pollEpoch += 1;
  if (pollTimer) {
    clearTimeout(pollTimer);
    pollTimer = null;
  }
  pollController?.abort();
  pollController = null;
  polling.value = false;
}

function abortActiveRequests(): void {
  runEpoch += 1;
  inspectEpoch += 1;
  runController?.abort();
  runController = null;
  running.value = false;
  inspectController?.abort();
  inspectController = null;
  listController?.abort();
  listController = null;
  loadingLists.value = false;
  stopPolling();
  cancelPendingStepUp();
}

function cancelPendingStepUp(): void {
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
}

async function refreshScriptSha(): Promise<void> {
  const myEpoch = ++shaEpoch;
  const digest = await sha256HexBytes(scriptBody.value);
  if (myEpoch === shaEpoch) {
    scriptSha256.value = digest;
  }
}

async function refreshAll(): Promise<void> {
  listController?.abort();
  const ctrl = new AbortController();
  listController = ctrl;
  loadingLists.value = true;
  errorMessage.value = null;
  try {
    const [tplRes, runsRes] = await Promise.all([
      listScriptTemplates({ limit: 50 }, ctrl.signal),
      listScriptRuns({ limit: 25 }, ctrl.signal),
    ]);
    if (ctrl.signal.aborted) return;
    templates.value = Array.isArray(tplRes.data) ? tplRes.data : [];
    recentRuns.value = Array.isArray(runsRes.data) ? runsRes.data : [];
  } catch (err) {
    if (!isAbortError(err)) {
      errorMessage.value = err instanceof Error ? err.message : 'Failed to load script templates and run history.';
    }
  } finally {
    if (listController === ctrl) {
      listController = null;
      loadingLists.value = false;
    }
  }
}

function scheduleNextPoll(runId: string, myEpoch: number): void {
  if (unmounted || myEpoch !== pollEpoch) return;
  pollTimer = setTimeout(() => {
    void pollOnce(runId, myEpoch);
  }, SCRIPT_RUN_POLL_INTERVAL_MS);
}

async function pollOnce(runId: string, myEpoch: number): Promise<void> {
  if (unmounted || myEpoch !== pollEpoch) return;
  pollController?.abort();
  const ctrl = new AbortController();
  pollController = ctrl;
  try {
    const res = await getScriptRun(runId, ctrl.signal);
    if (unmounted || myEpoch !== pollEpoch || ctrl.signal.aborted) return;
    activeRun.value = res.data;
    upsertRecentRun(res.data);
    if (isTerminalScriptRunStatus(res.data.status)) {
      stopPolling();
    } else {
      scheduleNextPoll(runId, myEpoch);
    }
  } catch (err) {
    if (unmounted || isAbortError(err) || myEpoch !== pollEpoch) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to poll script run status.';
    stopPolling();
  }
}

function startPollingRun(runId: string): void {
  if (unmounted) return;
  stopPolling();
  const myEpoch = pollEpoch;
  polling.value = true;
  scheduleNextPoll(runId, myEpoch);
}

function handleStreamRefresh(): void {
  if (!activeRun.value) return;
  void pollOnce(activeRun.value.id, pollEpoch);
}

function upsertRecentRun(run: ScriptRunSummaryDto): void {
  const exists = recentRuns.value.some((r) => r.id === run.id);
  recentRuns.value = exists
    ? recentRuns.value.map((r) => (r.id === run.id ? run : r))
    : [run, ...recentRuns.value].slice(0, 25);
}

function toggleHost(nodeId: string): void {
  if (selectedNodeIds.value.includes(nodeId)) {
    selectedNodeIds.value = selectedNodeIds.value.filter((id) => id !== nodeId);
  } else {
    selectedNodeIds.value = [...selectedNodeIds.value, nodeId];
  }
}

function selectAllReady(): void {
  selectedNodeIds.value = filteredHosts.value
    .filter((h) => h.status === HOST_STATE.ONLINE && Boolean(h.script_runner_enabled))
    .map((h) => h.id);
}

function clearSelection(): void {
  selectedNodeIds.value = [];
}

function loadTemplate(tpl: ScriptTemplateDto): void {
  activeTemplateId.value = tpl.id;
  scriptName.value = tpl.name;
  shell.value = tpl.shell;
  scriptBody.value = tpl.script_body;
  timeoutSecs.value = tpl.timeout_secs;
  workingDir.value = tpl.working_dir ?? '';
  actionNotice.value = `Loaded template "${tpl.name}".`;
}

async function handleSaveTemplate(): Promise<void> {
  if (!props.isAdmin || savingTemplate.value) return;
  const cleanName = scriptName.value.trim();
  if (!cleanName) {
    errorMessage.value = 'Enter a script name before saving a template.';
    return;
  }
  if (validationError.value) {
    errorMessage.value = validationError.value;
    return;
  }
  savingTemplate.value = true;
  errorMessage.value = null;
  try {
    const res = await createScriptTemplate({
      name: cleanName,
      shell: shell.value,
      script_body: scriptBody.value,
      timeout_secs: Math.trunc(Number(timeoutSecs.value)),
      working_dir: workingDir.value.trim() || null,
    });
    templates.value = [res.data, ...templates.value];
    activeTemplateId.value = res.data.id;
    actionNotice.value = `Saved script template "${res.data.name}".`;
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to save script template.';
  } finally {
    savingTemplate.value = false;
  }
}

async function handleDeleteTemplate(tpl: ScriptTemplateDto): Promise<void> {
  if (!props.isAdmin || busyTemplateId.value === tpl.id) return;
  busyTemplateId.value = tpl.id;
  errorMessage.value = null;
  try {
    await deleteScriptTemplate(tpl.id);
    templates.value = templates.value.filter((t) => t.id !== tpl.id);
    if (activeTemplateId.value === tpl.id) activeTemplateId.value = null;
    actionNotice.value = `Deleted template "${tpl.name}".`;
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to delete script template.';
  } finally {
    busyTemplateId.value = null;
  }
}

async function handleRunScript(): Promise<void> {
  if (!canRun.value) return;
  const myEpoch = ++runEpoch;
  runController?.abort();
  const ctrl = new AbortController();
  runController = ctrl;
  running.value = true;
  errorMessage.value = null;
  actionNotice.value = null;
  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await app.requestStepUp({
        actionSummary: `Run Script on ${selectedNodeIds.value.length} Host${selectedNodeIds.value.length === 1 ? '' : 's'}`,
        resourceId: props.workspaceId,
        action: ACTION_SCRIPT_RUN,
        targetId: props.workspaceId,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken || unmounted || myEpoch !== runEpoch || ctrl.signal.aborted) return;

    const res = await runHostScript(
      {
        template_id: activeTemplateId.value,
        name: scriptName.value.trim() || undefined,
        shell: shell.value,
        script_body: scriptBody.value,
        timeout_secs: Math.trunc(Number(timeoutSecs.value)),
        working_dir: workingDir.value.trim(),
        node_ids: selectedNodeIds.value,
      },
      {
        stepUpToken,
        approvalRequestId: approvalRequestId.value.trim() || undefined,
        signal: ctrl.signal,
      },
    );
    if (unmounted || myEpoch !== runEpoch || ctrl.signal.aborted) return;
    approvalRequestId.value = '';
    activeRun.value = res.data;
    upsertRecentRun(res.data);
    if (!isTerminalScriptRunStatus(res.data.status)) {
      startPollingRun(res.data.id);
    }
  } catch (err) {
    if (!unmounted && myEpoch === runEpoch && !isAbortError(err)) {
      errorMessage.value = err instanceof Error ? err.message : 'Failed to start multi-host script run.';
    }
  } finally {
    if (runController === ctrl) {
      runController = null;
      running.value = false;
    }
  }
}

async function handleCancelRun(): Promise<void> {
  if (!activeRun.value || !props.isAdmin || cancelling.value) return;
  cancelling.value = true;
  errorMessage.value = null;
  try {
    const res = await cancelScriptRun(activeRun.value.id);
    stopPolling();
    activeRun.value = res.data;
    upsertRecentRun(res.data);
    actionNotice.value = `Cancelled script run "${res.data.name}".`;
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to cancel script run.';
  } finally {
    cancelling.value = false;
  }
}

async function inspectHistoryRun(runId: string): Promise<void> {
  stopPolling();
  const myEpoch = ++inspectEpoch;
  inspectController?.abort();
  const ctrl = new AbortController();
  inspectController = ctrl;
  errorMessage.value = null;
  try {
    const res = await getScriptRun(runId, ctrl.signal);
    if (unmounted || myEpoch !== inspectEpoch || ctrl.signal.aborted) return;
    activeRun.value = res.data;
    if (!isTerminalScriptRunStatus(res.data.status)) {
      startPollingRun(res.data.id);
    }
  } catch (err) {
    if (!unmounted && myEpoch === inspectEpoch && !isAbortError(err)) {
      errorMessage.value = err instanceof Error ? err.message : 'Failed to load script run details.';
    }
  } finally {
    if (inspectController === ctrl) inspectController = null;
  }
}

watch(scriptBody, () => {
  void refreshScriptSha();
});

watch(
  () => props.workspaceId,
  () => {
    abortActiveRequests();
    selectedNodeIds.value = [];
    activeRun.value = null;
    templates.value = [];
    recentRuns.value = [];
    void refreshAll();
  },
);

onMounted(() => {
  void refreshAll();
});

onUnmounted(() => {
  unmounted = true;
  abortActiveRequests();
});

defineExpose({ refreshAll });
</script>

<template>
  <div class="sr-root" data-testid="script-runner-panel">
    <div v-if="actionNotice" class="notice-banner" role="status">
      <span>{{ actionNotice }}</span>
      <button type="button" class="btn btn-ghost btn-xs" @click="actionNotice = null">Dismiss</button>
    </div>

    <div v-if="errorMessage" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" />
      <span class="flex-1">{{ errorMessage }}</span>
      <button type="button" class="btn btn-secondary btn-xs" @click="refreshAll">Retry</button>
    </div>

    <div class="sr-grid">
      <section class="card sr-card sr-targets-col">
        <header class="card-head">
          <div>
            <h3 class="card-title">Target Hosts</h3>
            <p class="sub-copy font-mono">{{ selectedNodeIds.length }} selected · {{ readyHostsCount }} ready</p>
          </div>
          <div class="head-btns">
            <button type="button" class="btn btn-secondary btn-xs" data-testid="scripts-select-ready-btn" @click="selectAllReady">
              Select All Ready
            </button>
            <button type="button" class="btn btn-ghost btn-xs" data-testid="scripts-clear-targets-btn" @click="clearSelection">
              Clear
            </button>
          </div>
        </header>

        <div class="field-group">
          <label :for="runtimeFilterId" class="sr-only">Filter hosts by runtime</label>
          <select :id="runtimeFilterId" v-model="runtimeFilter" class="select select-sm" data-testid="scripts-runtime-filter">
            <option :value="RUNTIME_FILTER.ALL">All Runtimes</option>
            <option :value="RUNTIME_FILTER.BARE_METAL">Linux</option>
            <option :value="RUNTIME_FILTER.DOCKER">Docker</option>
            <option :value="RUNTIME_FILTER.DOCKER_SWARM">Swarm</option>
            <option :value="RUNTIME_FILTER.KUBERNETES">Kubernetes</option>
          </select>
        </div>

        <EmptyState
          v-if="filteredHosts.length === 0"
          compact
          icon="server"
          title="No matching hosts"
          description="Enroll Linux agents and grant a signed Script Runner capability lease to execute fleet scripts without SSH."
        />

        <div v-else class="host-checklist" role="group" aria-label="Target hosts">
          <label v-for="h in filteredHosts" :key="h.id" class="host-check-row">
            <input
              type="checkbox"
              :checked="selectedNodeIds.includes(h.id)"
              :data-testid="`scripts-host-checkbox-${h.hostname}`"
              @change="toggleHost(h.id)"
            />
            <div class="host-check-copy">
              <div class="host-check-top">
                <span class="font-mono font-semibold">{{ h.hostname }}</span>
                <StatusDot :status="h.status" />
              </div>
              <div class="host-check-meta font-mono">
                <span class="badge badge-neutral">{{ runtimeLabel(h.runtime_kind) }}</span>
                <span class="badge" :class="h.script_runner_enabled ? 'badge-agent' : 'badge-amber'">
                  {{ h.script_runner_enabled ? 'Runner Ready' : 'Lease Required' }}
                </span>
              </div>
            </div>
          </label>
        </div>

        <AgentLeaseQuickBar
          v-if="firstLeaseNeededHost"
          :node-id="firstLeaseNeededHost.id"
          :hostname="firstLeaseNeededHost.hostname"
          :required-capabilities="SCRIPT_RUNNER_REQUIRED_CAPS"
          compact
          test-id="scripts-lease-bar"
        />

        <div class="tpl-section">
          <h4 class="meta-heading font-mono">SAVED TEMPLATES ({{ templates.length }})</h4>
          <p v-if="templates.length === 0" class="sub-copy">Save a reusable command script from the editor.</p>
          <ul v-else class="tpl-list">
            <li v-for="tpl in templates" :key="tpl.id" class="tpl-row">
              <div class="tpl-info">
                <span class="font-semibold text-xs">{{ tpl.name }}</span>
                <span class="sub-copy font-mono">
                  {{ tpl.shell }} · {{ tpl.timeout_secs }}s
                  <template v-if="tpl.cron_expr">
                    · <span class="badge font-mono" :class="tpl.cron_enabled ? 'badge-sky' : 'badge-neutral'">
                      {{ tpl.cron_enabled ? `Cron: ${tpl.cron_expr}` : 'Cron paused' }}
                    </span>
                  </template>
                </span>
              </div>
              <div class="tpl-actions">
                <button
                  type="button"
                  class="btn btn-secondary btn-xs"
                  :data-testid="`scripts-load-template-${tpl.id}`"
                  @click="loadTemplate(tpl)"
                >
                  Load
                </button>
                <button
                  v-if="canScheduleTemplates"
                  type="button"
                  class="btn btn-secondary btn-xs"
                  :data-testid="`scripts-schedule-template-${tpl.id}`"
                  @click="schedulingTemplate = tpl"
                >
                  Schedule
                </button>
                <button
                  v-if="isAdmin"
                  type="button"
                  class="btn btn-danger btn-xs"
                  :data-testid="`scripts-delete-template-${tpl.id}`"
                  :disabled="busyTemplateId === tpl.id"
                  @click="handleDeleteTemplate(tpl)"
                >
                  Delete
                </button>
              </div>
            </li>
          </ul>
        </div>
      </section>

      <section class="card sr-card sr-editor-col">
        <header class="card-head">
          <div>
            <h3 class="card-title">Ad-Hoc Script Editor</h3>
            <p class="sub-copy">Bounded non-interactive execution over outbound WSS tunnels (redacted output).</p>
          </div>
          <span class="sub-copy font-mono">{{ formatBytes(scriptByteLen) }} / {{ formatBytes(MAX_SCRIPT_BODY_BYTES) }}</span>
        </header>

        <div class="editor-meta-grid">
          <div class="field-group">
            <label :for="nameInputId" class="field-label">Run / Template Name</label>
            <input :id="nameInputId" v-model="scriptName" type="text" class="input input-sm" data-testid="scripts-name-input" placeholder="Fleet Health Check" maxlength="128" />
          </div>
          <div class="field-group">
            <label :for="shellSelectId" class="field-label">Shell</label>
            <select :id="shellSelectId" v-model="shell" class="select select-sm font-mono" data-testid="scripts-shell-select">
              <option :value="SCRIPT_SHELL.BASH">/bin/bash (bash)</option>
              <option :value="SCRIPT_SHELL.SH">/bin/sh (sh)</option>
            </select>
          </div>
          <div class="field-group">
            <label :for="cwdInputId" class="field-label">Working Directory (Optional)</label>
            <input :id="cwdInputId" v-model="workingDir" type="text" class="input input-sm font-mono" data-testid="scripts-cwd-input" placeholder="/tmp" />
          </div>
          <div class="field-group">
            <label :for="timeoutInputId" class="field-label">Timeout ({{ MIN_SCRIPT_TIMEOUT_SECS }}–{{ MAX_SCRIPT_TIMEOUT_SECS }}s)</label>
            <input :id="timeoutInputId" v-model.number="timeoutSecs" type="number" :min="MIN_SCRIPT_TIMEOUT_SECS" :max="MAX_SCRIPT_TIMEOUT_SECS" class="input input-sm font-mono" data-testid="scripts-timeout-input" />
          </div>
        </div>

        <div class="field-group">
          <label :for="bodyInputId" class="field-label">Script Body</label>
          <textarea
            :id="bodyInputId"
            v-model="scriptBody"
            class="textarea script-textarea font-mono"
            data-testid="scripts-body-textarea"
            spellcheck="false"
            placeholder="set -euo pipefail&#10;uptime&#10;df -h /"
          />
        </div>

        <FourEyesApprovalBar
          v-if="isAdmin"
          v-model="approvalRequestId"
          :action-kind="ACTION_SCRIPT_RUN"
          :target-id="workspaceId"
          :target-label="`${selectedNodeIds.length} target host(s)`"
          :payload="approvalPayload"
          :mandatory="true"
          :reason="scriptName.trim() || 'Multi-host ad-hoc script execution'"
          input-test-id="scripts-approval-input"
          queue-btn-test-id="scripts-queue-approval-btn"
          :disabled="running"
        />

        <p
          v-if="inlineValidationError"
          class="field-err"
          role="alert"
          data-testid="scripts-validation-error"
        >
          {{ inlineValidationError }}
        </p>

        <div class="editor-actions">
          <button
            v-if="isAdmin"
            type="button"
            class="btn btn-secondary btn-sm"
            data-testid="scripts-save-template-btn"
            :disabled="savingTemplate || !scriptName.trim() || !scriptBody.trim()"
            @click="handleSaveTemplate"
          >
            <span v-if="savingTemplate" class="spinner" aria-hidden="true" />
            <span>Save Template</span>
          </button>
          <button
            v-if="isAdmin"
            type="button"
            class="btn btn-primary btn-sm"
            data-testid="scripts-run-btn"
            :disabled="!canRun"
            @click="handleRunScript"
          >
            <span v-if="running" class="spinner" aria-hidden="true" />
            <BaseIcon v-else name="terminal" :size="14" />
            <span>
              Run on {{ selectedNodeIds.length }} Host{{ selectedNodeIds.length === 1 ? '' : 's' }}
            </span>
          </button>
        </div>
      </section>
    </div>

    <ScriptOutputCards
      v-if="activeRun"
      :run="activeRun"
      :is-admin="isAdmin"
      :polling="polling"
      :cancelling="cancelling"
      @cancel="handleCancelRun"
      @refresh-run="handleStreamRefresh"
    />

    <section class="card sr-card">
      <header class="card-head">
        <h3 class="card-title">Recent Script Runs</h3>
        <span class="sub-copy font-mono">{{ recentRuns.length }} recorded</span>
      </header>

      <div v-if="loadingLists && recentRuns.length === 0" class="sr-skeleton" aria-busy="true">
        <USkeleton class="h-10 w-full" />
      </div>
      <EmptyState
        v-else-if="recentRuns.length === 0"
        compact
        icon="terminal"
        title="No script runs yet"
        description="Select target hosts above and run a script to inspect live multi-host stdout/stderr results."
      />
      <div v-else class="table-scroll-wrapper">
        <table class="operational-table" data-testid="scripts-history-table">
          <thead>
            <tr>
              <th scope="col">Run</th>
              <th scope="col">Shell</th>
              <th scope="col">Targets</th>
              <th scope="col">Status</th>
              <th scope="col">Started</th>
              <th scope="col" class="text-right">Inspect</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="r in recentRuns" :key="r.id">
              <td>
                <div class="run-title-cell">
                  <span class="font-semibold">{{ r.name }}</span>
                  <span class="sub-copy font-mono">{{ r.id.slice(0, 8) }}</span>
                </div>
              </td>
              <td class="font-mono text-xs">{{ r.shell }}</td>
              <td class="font-mono text-xs tabular-nums">{{ r.succeeded_count }}/{{ r.target_count }} ok · {{ r.failed_count }} fail</td>
              <td>
                <StatusDot :status="r.status" :variant="scriptRunStatusTone(r.status)" :label="scriptRunStatusLabel(r.status)" />
              </td>
              <td class="font-mono text-xs">{{ formatRelativeTime(r.started_at) }}</td>
              <td>
                <div class="row-actions">
                  <button
                    type="button"
                    class="btn btn-secondary btn-xs"
                    :data-testid="`scripts-inspect-run-${r.id}`"
                    @click="inspectHistoryRun(r.id)"
                  >
                    Inspect
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <ScriptTemplateScheduleModal
      :open="Boolean(schedulingTemplate)"
      :template="schedulingTemplate"
      :hosts="hosts"
      @close="schedulingTemplate = null"
      @saved="handleScheduleSaved"
    />
  </div>
</template>

<style scoped>
.sr-root { display: flex; flex-direction: column; gap: 14px; min-width: 0; }
.sr-grid { display: grid; grid-template-columns: minmax(280px, 360px) minmax(0, 1fr); gap: 14px; align-items: start; }
.sr-card { display: flex; flex-direction: column; gap: 12px; padding: 14px 16px; min-width: 0; }
.card-head, .head-btns, .host-check-top, .host-check-meta, .tpl-row, .tpl-actions, .editor-actions, .row-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.card-head, .tpl-row { justify-content: space-between; }
.editor-actions, .row-actions { justify-content: flex-end; }
.card-title { font-size: var(--text-title-sm); font-weight: 600; color: var(--text-primary); }
.host-checklist { display: flex; flex-direction: column; gap: 6px; max-height: 260px; overflow-y: auto; }
.host-check-row { display: flex; align-items: flex-start; gap: 8px; padding: 8px 10px; border-radius: var(--rounded-md); border: 1px solid var(--color-border-subtle); background-color: var(--surface-1); cursor: pointer; }
.host-check-copy { display: flex; flex-direction: column; gap: 4px; min-width: 0; flex: 1; }
.tpl-section { display: flex; flex-direction: column; gap: 8px; padding-top: 8px; border-top: 1px solid var(--color-border-subtle); }
.meta-heading { font-size: 11px; font-weight: 600; color: var(--text-muted); }
.tpl-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 6px; max-height: 180px; overflow-y: auto; }
.tpl-row { padding: 8px 10px; border-radius: var(--rounded-md); background-color: var(--surface-1); border: 1px solid var(--color-border-subtle); }
.tpl-info, .run-title-cell { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.editor-meta-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
.script-textarea { min-height: 180px; font-size: 12px; line-height: 1.5; background-color: var(--bg-terminal); }
.notice-banner { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 10px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.sr-skeleton { display: flex; flex-direction: column; gap: 8px; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
@media (max-width: 1023.98px) {
  .sr-grid { grid-template-columns: minmax(0, 1fr); }
}
@media (max-width: 639.98px) {
  .editor-meta-grid { grid-template-columns: minmax(0, 1fr); }
}
</style>
