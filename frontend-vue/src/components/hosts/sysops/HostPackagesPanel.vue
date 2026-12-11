<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import { APPROVAL_UUID_REGEX } from '@/api/approvals';
import type { HostSummaryDto } from '@/api/hosts';
import {
  ACTION_HOST_PACKAGES_MUTATE,
  APT_UPGRADE_MODE,
  MAX_APT_UPGRADE_PACKAGES,
  buildHostPackagesUpgradeStreamUrl,
  buildPackagesRefreshApprovalPayload,
  buildPackagesUpgradeApprovalPayload,
  listHostPackages,
  refreshHostAptIndex,
  upgradeHostPackages,
  type HostPackageUpdateDto,
  type HostPackagesOpResultDto,
  type HostPackagesSnapshot,
} from '@/api/sysops';
import { SSE_STREAM_STATE, useSseStream } from '@/composables/useSseStream';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import LiveStreamTerminal from '@/components/common/LiveStreamTerminal.vue';
import { formatUtcTimestamp, isAbortError, splitRedactedSegments } from '@/utils/format';

const PKG_OP_KIND = {
  REFRESH: 'refresh',
  UPGRADE_SECURITY: 'upgrade_security',
  UPGRADE_SELECTED: 'upgrade_selected',
} as const;

type PkgOpKind = (typeof PKG_OP_KIND)[keyof typeof PKG_OP_KIND];

const props = defineProps<{
  host: HostSummaryDto | null;
  isAdmin: boolean;
  workspaceId: string;
}>();

const app = useAppStore();
const auth = useAuthStore();
const uid = useId();
const secFilterId = `pkg-sec-${uid}`;

const loading = ref(false);
const executing = ref(false);
const errorMessage = ref<string | null>(null);
const actionNotice = ref<string | null>(null);
const snapshot = ref<HostPackagesSnapshot | null>(null);
const lastOpResult = ref<HostPackagesOpResultDto | null>(null);
const outputExpanded = ref(true);

const search = ref('');
const securityOnly = ref(false);
const selectedNames = ref<string[]>([]);

const pendingOp = ref<PkgOpKind | null>(null);
const opApprovalId = ref('');
const opError = ref<string | null>(null);
const upgradeSse = useSseStream();

let listController: AbortController | null = null;
let opController: AbortController | null = null;
let awaitingStepUp = false;

const filteredPackages = computed<HostPackageUpdateDto[]>(() => {
  const list = snapshot.value?.upgradable ?? [];
  const q = search.value.trim().toLowerCase();
  return list.filter((pkg) => {
    if (securityOnly.value && !pkg.is_security) return false;
    return !q || pkg.name.toLowerCase().includes(q) || pkg.suite.toLowerCase().includes(q);
  });
});

const selectedSet = computed(() => new Set(selectedNames.value));
const selectionLimitReached = computed(() => selectedNames.value.length >= MAX_APT_UPGRADE_PACKAGES);

const opApprovalPayload = computed<Record<string, unknown> | null>(() => {
  if (!props.host || !pendingOp.value) return null;
  if (pendingOp.value === PKG_OP_KIND.REFRESH) {
    return buildPackagesRefreshApprovalPayload(props.host.id);
  }
  if (pendingOp.value === PKG_OP_KIND.UPGRADE_SECURITY) {
    return buildPackagesUpgradeApprovalPayload(props.host.id, APT_UPGRADE_MODE.SECURITY_ONLY, []);
  }
  return buildPackagesUpgradeApprovalPayload(
    props.host.id,
    APT_UPGRADE_MODE.SELECTED_PACKAGES,
    selectedNames.value,
  );
});

const opTitle = computed(() => {
  if (pendingOp.value === PKG_OP_KIND.REFRESH) return 'Refresh APT Package Index (apt-get update)';
  if (pendingOp.value === PKG_OP_KIND.UPGRADE_SECURITY) return 'Upgrade Security Packages';
  return `Upgrade ${selectedNames.value.length} Selected Package(s)`;
});

const canConfirmOp = computed(() => {
  if (!props.host || !pendingOp.value || executing.value) return false;
  if (pendingOp.value === PKG_OP_KIND.UPGRADE_SELECTED && selectedNames.value.length === 0) return false;
  if (auth.canBypassFourEyes) return true;
  return APPROVAL_UUID_REGEX.test(opApprovalId.value.trim());
});

const outputLines = computed(() => (lastOpResult.value?.output ?? '').split(/\r?\n/));

const showLiveUpgradeTerminal = computed(() => {
  const st = upgradeSse.state.value;
  return (
    pendingOp.value !== null &&
    pendingOp.value !== PKG_OP_KIND.REFRESH &&
    (st === SSE_STREAM_STATE.CONNECTING ||
      st === SSE_STREAM_STATE.STREAMING ||
      upgradeSse.lines.value.length > 0)
  );
});

function extractOpResultDto(raw: unknown): HostPackagesOpResultDto | null {
  if (!raw || typeof raw !== 'object') return null;
  const candidate = raw as Partial<HostPackagesOpResultDto>;
  if (
    typeof candidate.exit_code === 'number' &&
    candidate.snapshot &&
    typeof candidate.snapshot === 'object' &&
    Array.isArray(candidate.snapshot.upgradable)
  ) {
    return candidate as HostPackagesOpResultDto;
  }
  return null;
}

function applyOpSuccess(kind: PkgOpKind, data: HostPackagesOpResultDto): void {
  lastOpResult.value = data;
  outputExpanded.value = true;
  snapshot.value = data.snapshot;
  const stillAvailable = new Set(data.snapshot.upgradable.map((p) => p.name));
  selectedNames.value = selectedNames.value.filter((n) => stillAvailable.has(n));
  pendingOp.value = null;
  opApprovalId.value = '';
  actionNotice.value =
    kind === PKG_OP_KIND.REFRESH
      ? `APT index refreshed (${data.duration_ms} ms).`
      : `Upgraded ${data.upgraded_packages.length} package(s) in ${data.duration_ms} ms.`;
}

function cancelStepUpIfWaiting(): void {
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
}

function abortAll(): void {
  listController?.abort();
  listController = null;
  opController?.abort();
  opController = null;
  upgradeSse.stop();
  loading.value = false;
  executing.value = false;
  cancelStepUpIfWaiting();
}

function togglePackage(name: string, checked: boolean): void {
  if (checked) {
    if (!selectedSet.value.has(name) && selectedNames.value.length < MAX_APT_UPGRADE_PACKAGES) {
      selectedNames.value = [...selectedNames.value, name];
    }
  } else {
    selectedNames.value = selectedNames.value.filter((n) => n !== name);
  }
}

async function refresh(): Promise<void> {
  listController?.abort();
  listController = null;
  if (!props.host) {
    snapshot.value = null;
    loading.value = false;
    errorMessage.value = null;
    return;
  }
  if (!props.host.tunnel_connected) {
    snapshot.value = null;
    loading.value = false;
    errorMessage.value = 'Agent tunnel is disconnected — package inspection requires an active tunnel.';
    return;
  }
  const hostId = props.host.id;
  const ctrl = new AbortController();
  listController = ctrl;
  loading.value = true;
  errorMessage.value = null;
  try {
    const res = await listHostPackages(hostId, ctrl.signal);
    if (listController !== ctrl || ctrl.signal.aborted || props.host?.id !== hostId) return;
    snapshot.value = res.data;
    const validNames = new Set(res.data.upgradable.map((p) => p.name));
    selectedNames.value = selectedNames.value.filter((n) => validNames.has(n));
  } catch (err) {
    if (isAbortError(err) || listController !== ctrl) return;
    snapshot.value = null;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to list upgradable OS packages.';
  } finally {
    if (listController === ctrl) {
      listController = null;
      loading.value = false;
    }
  }
}

function openOpModal(kind: PkgOpKind): void {
  if (!props.isAdmin || !props.host || !snapshot.value?.apt_available || executing.value) return;
  if (kind === PKG_OP_KIND.UPGRADE_SELECTED && selectedNames.value.length === 0) return;
  pendingOp.value = kind;
  opApprovalId.value = '';
  opError.value = null;
  upgradeSse.reset();
}

function closeOpModal(): void {
  if (executing.value) return;
  upgradeSse.reset();
  pendingOp.value = null;
  opApprovalId.value = '';
  opError.value = null;
  cancelStepUpIfWaiting();
}

async function confirmOp(): Promise<void> {
  if (!props.host || !pendingOp.value || !canConfirmOp.value) return;
  const host = props.host;
  const kind = pendingOp.value;
  opController?.abort();
  const ctrl = new AbortController();
  opController = ctrl;
  executing.value = true;
  opError.value = null;

  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await app.requestStepUp({
        actionSummary: `${opTitle.value} on ${host.hostname}`,
        resourceId: host.id,
        action: ACTION_HOST_PACKAGES_MUTATE,
        targetId: host.id,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken || ctrl.signal.aborted) return;

    const opts = {
      stepUpToken,
      approvalRequestId: opApprovalId.value.trim() || undefined,
      signal: ctrl.signal,
    };
    if (kind === PKG_OP_KIND.REFRESH) {
      const res = await refreshHostAptIndex(host.id, opts);
      if (opController !== ctrl || ctrl.signal.aborted) return;
      applyOpSuccess(kind, res.data);
      return;
    }

    const upgradeReq = {
      mode:
        kind === PKG_OP_KIND.UPGRADE_SECURITY
          ? APT_UPGRADE_MODE.SECURITY_ONLY
          : APT_UPGRADE_MODE.SELECTED_PACKAGES,
      packages: kind === PKG_OP_KIND.UPGRADE_SECURITY ? [] : [...selectedNames.value],
    };

    const outcome = await upgradeSse.start({
      url: buildHostPackagesUpgradeStreamUrl(host.id),
      method: 'POST',
      body: upgradeReq,
      stepUpToken,
      approvalRequestId: opApprovalId.value.trim() || undefined,
      allowFallback: true,
    });
    if (opController !== ctrl || ctrl.signal.aborted) return;

    if (outcome.status === SSE_STREAM_STATE.DONE) {
      const parsed = extractOpResultDto(outcome.done?.summary_json);
      const exitCode = parsed ? parsed.exit_code : (outcome.done?.exit_code ?? 0);
      const streamedOutput = upgradeSse.lines.value.map((l) => l.text).join('\n');
      const fallbackSnap = snapshot.value ?? {
        checked_at: new Date().toISOString(),
        apt_available: true,
        upgradable: [],
        total_upgradable: 0,
        security_upgradable: 0,
        truncated: false,
        reboot_required: false,
        reboot_required_pkgs: [],
      };
      const resultDto: HostPackagesOpResultDto = parsed ?? {
        mode: upgradeReq.mode,
        upgraded_packages: upgradeReq.packages,
        exit_code: exitCode,
        duration_ms: 0,
        output: streamedOutput,
        output_truncated: upgradeSse.evictedLines.value > 0,
        reboot_required: fallbackSnap.reboot_required,
        snapshot: fallbackSnap,
      };
      if (exitCode !== 0) {
        lastOpResult.value = resultDto;
        outputExpanded.value = true;
        if (parsed) {
          snapshot.value = parsed.snapshot;
        } else {
          void refresh();
        }
        opError.value = `APT upgrade exited with non-zero code ${exitCode}. Inspect output for details.`;
        return;
      }
      applyOpSuccess(kind, resultDto);
      if (!parsed) {
        void refresh();
      }
      return;
    }

    if (outcome.status === SSE_STREAM_STATE.FALLBACK) {
      const maybeDirect =
        outcome.jsonPayload && typeof outcome.jsonPayload === 'object'
          ? extractOpResultDto((outcome.jsonPayload as { data?: unknown }).data)
          : null;
      if (maybeDirect) {
        applyOpSuccess(kind, maybeDirect);
        return;
      }
      const res = await upgradeHostPackages(host.id, upgradeReq, opts);
      if (opController !== ctrl || ctrl.signal.aborted) return;
      applyOpSuccess(kind, res.data);
      return;
    }

    if (outcome.status === SSE_STREAM_STATE.CANCELLED) {
      opError.value = 'APT upgrade stream cancelled.';
      return;
    }

    opError.value = outcome.message || 'APT package upgrade failed.';
  } catch (err) {
    if (isAbortError(err) || opController !== ctrl) return;
    opError.value = err instanceof Error ? err.message : 'APT package operation failed.';
  } finally {
    if (opController === ctrl) {
      opController = null;
      executing.value = false;
    }
  }
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && pendingOp.value && !executing.value && !app.stepUpPrompt) {
    event.preventDefault();
    closeOpModal();
  }
}

watch(
  () => [props.host?.id ?? '', props.workspaceId] as const,
  () => {
    abortAll();
    pendingOp.value = null;
    opError.value = null;
    actionNotice.value = null;
    errorMessage.value = null;
    lastOpResult.value = null;
    selectedNames.value = [];
    snapshot.value = null;
    void refresh();
  },
  { immediate: true },
);

watch(
  () => Boolean(pendingOp.value),
  (open) => {
    if (open) window.addEventListener('keydown', onKeydown);
    else window.removeEventListener('keydown', onKeydown);
  },
);

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown);
  abortAll();
});

defineExpose({ refresh });
</script>

<template>
  <div class="sysops-section" data-testid="host-packages-panel">
    <div class="card section-head-card">
      <div class="head-badges">
        <span class="badge badge-sky font-mono">
          <BaseIcon name="lucide:package" :size="12" />
          <span>Upgradable: {{ snapshot?.total_upgradable ?? 0 }}</span>
        </span>
        <span
          class="badge font-mono"
          :class="(snapshot?.security_upgradable ?? 0) > 0 ? 'badge-amber' : 'badge-emerald'"
          data-testid="pkg-security-badge"
        >
          Security: {{ snapshot?.security_upgradable ?? 0 }}
        </span>
        <span v-if="selectedNames.length > 0" class="badge badge-teal font-mono">
          Selected: {{ selectedNames.length }} / {{ MAX_APT_UPGRADE_PACKAGES }}
        </span>
      </div>

      <div class="head-actions">
        <template v-if="isAdmin">
          <button
            type="button"
            class="btn btn-secondary btn-sm"
            data-testid="pkg-refresh-index-btn"
            :disabled="!snapshot?.apt_available || executing"
            @click="openOpModal(PKG_OP_KIND.REFRESH)"
          >
            <BaseIcon name="refresh" :size="13" />
            <span>Refresh Index (apt update)</span>
          </button>
          <button
            type="button"
            class="btn btn-secondary btn-sm"
            data-testid="pkg-upgrade-security-btn"
            :disabled="!snapshot?.apt_available || (snapshot?.security_upgradable ?? 0) === 0 || executing"
            @click="openOpModal(PKG_OP_KIND.UPGRADE_SECURITY)"
          >
            <BaseIcon name="shield" :size="13" />
            <span>Upgrade Security</span>
          </button>
          <button
            type="button"
            class="btn btn-primary btn-sm"
            data-testid="pkg-upgrade-selected-btn"
            :disabled="!snapshot?.apt_available || selectedNames.length === 0 || executing"
            @click="openOpModal(PKG_OP_KIND.UPGRADE_SELECTED)"
          >
            <span>Upgrade Selected ({{ selectedNames.length }})</span>
          </button>
        </template>
        <button type="button" class="btn btn-secondary btn-sm" :disabled="!host || loading" @click="refresh">
          <span v-if="loading" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="refresh" :size="13" />
          <span>Reload</span>
        </button>
      </div>
    </div>

    <div v-if="snapshot?.reboot_required" class="warn-banner" role="status" data-testid="pkg-reboot-banner">
      <BaseIcon name="alert-triangle" :size="16" />
      <div class="warn-copy">
        <strong>Host Reboot Required</strong>
        <span class="font-mono">
          {{
            snapshot.reboot_required_pkgs.length > 0
              ? `Triggered by: ${snapshot.reboot_required_pkgs.join(', ')}`
              : '/var/run/reboot-required is present on this host.'
          }}
        </span>
      </div>
    </div>

    <div v-if="actionNotice" class="notice-banner" role="status">
      <span>{{ actionNotice }}</span>
      <button type="button" class="btn btn-ghost btn-xs" @click="actionNotice = null">Dismiss</button>
    </div>

    <div v-if="errorMessage" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="15" />
      <span class="flex-1">{{ errorMessage }}</span>
      <button type="button" class="btn btn-secondary btn-xs" @click="refresh">Retry</button>
    </div>

    <div v-if="lastOpResult" class="card output-card" data-testid="pkg-output-drawer">
      <div class="output-head">
        <button type="button" class="btn btn-ghost btn-xs" @click="outputExpanded = !outputExpanded">
          <BaseIcon :name="outputExpanded ? 'chevron-down' : 'chevron-right'" :size="14" />
          <span>Last APT Operation Output</span>
        </button>
        <div class="head-badges font-mono">
          <span class="badge" :class="lastOpResult.exit_code === 0 ? 'badge-emerald' : 'badge-rose'">
            exit {{ lastOpResult.exit_code }}
          </span>
          <span class="badge badge-neutral">{{ lastOpResult.duration_ms }} ms</span>
          <span v-if="lastOpResult.output_truncated" class="badge badge-amber">Truncated</span>
          <CopyButton :value="lastOpResult.output" size="xs" label="Copy" />
        </div>
      </div>
      <pre v-if="outputExpanded" class="output-pre font-mono"><template v-for="(line, lIdx) in outputLines" :key="lIdx"><template v-for="(seg, sIdx) in splitRedactedSegments(line)" :key="sIdx"><span v-if="seg.redacted" class="redacted-chip">[REDACTED]</span><template v-else>{{ seg.text }}</template></template>{{ '\n' }}</template></pre>
    </div>

    <div v-if="snapshot?.apt_available" class="filter-bar">
      <input
        v-model="search"
        type="search"
        class="input input-sm pkg-search"
        data-testid="pkg-search-input"
        placeholder="Filter packages by name or suite..."
        aria-label="Filter upgradable packages"
      />
      <label :for="secFilterId" class="sec-toggle">
        <input :id="secFilterId" v-model="securityOnly" type="checkbox" class="ui-switch" data-testid="pkg-security-filter" />
        <span>Security updates only</span>
      </label>
    </div>

    <div v-if="loading && !snapshot" class="card skeleton-box" aria-busy="true">
      <USkeleton class="h-10 w-full" />
      <USkeleton class="h-10 w-full" />
    </div>

    <EmptyState
      v-else-if="snapshot && !snapshot.apt_available"
      compact
      icon="lucide:package"
      title="APT package manager unavailable"
      description="This host does not expose apt-get/dpkg for Debian/Ubuntu package upgrades."
    />

    <EmptyState
      v-else-if="snapshot && filteredPackages.length === 0"
      compact
      icon="check-circle"
      title="No matching upgradable packages"
      description="All OS packages are up to date for the current filter."
    />

    <div v-else-if="snapshot" class="table-scroll-wrapper">
      <table class="operational-table" data-testid="pkg-table">
        <thead>
          <tr>
            <th v-if="isAdmin" scope="col" class="chk-col">Select</th>
            <th scope="col">Package</th>
            <th scope="col">Current</th>
            <th scope="col">Candidate</th>
            <th scope="col">Suite / Channel</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="pkg in filteredPackages" :key="`${pkg.name}:${pkg.arch}`">
            <td v-if="isAdmin" class="chk-col">
              <input
                type="checkbox"
                :data-testid="`pkg-select-${pkg.name}`"
                :checked="selectedSet.has(pkg.name)"
                :disabled="executing || (!selectedSet.has(pkg.name) && selectionLimitReached)"
                :aria-label="`Select ${pkg.name}`"
                @change="togglePackage(pkg.name, ($event.target as HTMLInputElement).checked)"
              />
            </td>
            <td class="font-mono font-semibold">
              {{ pkg.name }}
              <span v-if="pkg.arch" class="sub-copy">({{ pkg.arch }})</span>
            </td>
            <td class="font-mono">{{ pkg.current_version }}</td>
            <td class="font-mono text-primary-val">{{ pkg.candidate_version }}</td>
            <td>
              <div class="head-badges">
                <span v-if="pkg.is_security" class="badge badge-amber font-mono">Security</span>
                <span class="sub-copy font-mono">{{ pkg.suite || '--' }}</span>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <div v-if="snapshot" class="meta-foot font-mono">
      <span>Checked {{ formatUtcTimestamp(snapshot.checked_at) }}</span>
      <span v-if="snapshot.truncated">· List capped at 500 packages</span>
    </div>

    <Teleport to="body">
      <div v-if="pendingOp && host" class="modal-backdrop z-100" data-testid="pkg-op-dialog" @click.self="closeOpModal">
        <section class="modal-dialog pkg-modal" role="dialog" aria-modal="true" :aria-label="opTitle">
          <header class="modal-head">
            <h2 class="modal-title">{{ opTitle }} · {{ host.hostname }}</h2>
            <button type="button" class="btn btn-ghost icon-btn" aria-label="Close modal" :disabled="executing" @click="closeOpModal">
              <BaseIcon name="x" :size="16" />
            </button>
          </header>

          <p v-if="pendingOp === PKG_OP_KIND.UPGRADE_SELECTED" class="sub-copy font-mono">
            Packages: {{ selectedNames.join(', ') }}
          </p>

          <div v-if="opError" class="alert-banner" role="alert" data-testid="pkg-op-error">
            <BaseIcon name="alert-circle" :size="15" />
            <span>{{ opError }}</span>
          </div>

          <div v-if="upgradeSse.currentPhase.value && executing" class="phase-pill-row font-mono" data-testid="pkg-upgrade-phase-banner">
            <span class="badge badge-sky">{{ upgradeSse.currentPhase.value }}</span>
            <span class="sub-copy">{{ upgradeSse.phaseMessage.value }}</span>
          </div>

          <LiveStreamTerminal
            v-if="showLiveUpgradeTerminal"
            title="Live APT Upgrade Output"
            :state="upgradeSse.state.value"
            :lines="upgradeSse.lines.value"
            :evicted-lines="upgradeSse.evictedLines.value"
            :auto-scroll="upgradeSse.autoScroll.value"
            :error-message="upgradeSse.errorMessage.value"
            empty-text="Streaming apt-get output..."
            max-height-class="sm"
            test-id="pkg-upgrade-live-terminal"
            @toggle-auto-scroll="upgradeSse.toggleAutoScroll()"
          />

          <FourEyesApprovalBar
            v-model="opApprovalId"
            :action-kind="ACTION_HOST_PACKAGES_MUTATE"
            :target-id="host.id"
            :target-label="host.hostname"
            :payload="opApprovalPayload"
            :mandatory="true"
            :reason="`${opTitle} on ${host.hostname}`"
            input-test-id="pkg-op-approval-input"
            queue-btn-test-id="pkg-op-queue-approval-btn"
            :disabled="executing"
          />

          <footer class="modal-actions">
            <button
              v-if="executing && upgradeSse.isStreaming.value"
              type="button"
              class="btn btn-danger"
              data-testid="pkg-op-abort-stream-btn"
              @click="upgradeSse.stop()"
            >
              Stop Stream
            </button>
            <button type="button" class="btn btn-secondary" data-testid="pkg-op-cancel-btn" :disabled="executing" @click="closeOpModal">Cancel</button>
            <button type="button" class="btn btn-primary" data-testid="pkg-op-confirm-btn" :disabled="!canConfirmOp" @click="confirmOp">
              <span v-if="executing" class="spinner" aria-hidden="true" />
              <span>{{ executing ? 'Running APT...' : 'Execute' }}</span>
            </button>
          </footer>
        </section>
      </div>
    </Teleport>
  </div>
</template>

<style scoped>
.sysops-section { display: flex; flex-direction: column; gap: 12px; }
.section-head-card { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; padding: 12px 16px; }
.head-badges, .head-actions, .filter-bar, .output-head, .modal-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.output-head, .filter-bar { justify-content: space-between; }
.modal-actions { justify-content: flex-end; }
.pkg-search { width: min(320px, 100%); }
.sec-toggle { display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-caption); color: var(--text-primary); cursor: pointer; }
.warn-banner { display: flex; align-items: flex-start; gap: 10px; padding: 10px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); font-size: var(--text-caption); }
.warn-copy { display: flex; flex-direction: column; gap: 2px; }
.notice-banner { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.output-card { padding: 10px 12px; display: flex; flex-direction: column; gap: 8px; }
.output-pre { margin: 0; padding: 10px 12px; border-radius: var(--rounded-md); background-color: var(--bg-terminal); border: 1px solid var(--color-border-subtle); font-size: 11px; max-height: 220px; overflow: auto; white-space: pre-wrap; word-break: break-word; }
.redacted-chip { display: inline-block; padding: 0 4px; border-radius: var(--rounded-sm); background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); font-weight: 600; }
.chk-col { width: 44px; text-align: center; }
.text-primary-val { color: var(--color-primary); }
.skeleton-box { display: flex; flex-direction: column; gap: 8px; padding: 16px; }
.meta-foot, .sub-copy { font-size: 11px; color: var(--text-muted); }
.pkg-modal { width: min(640px, 95vw); max-height: 90vh; overflow-y: auto; display: flex; flex-direction: column; gap: 12px; }
.phase-pill-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.modal-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
</style>
