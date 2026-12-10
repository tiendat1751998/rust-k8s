<script setup lang="ts">
import { computed, onBeforeUnmount, onUnmounted, ref, useId, watch } from 'vue';
import {
  isFourEyesApprovalRequiredError,
  validateOptionalApprovalUuid,
} from '@/api/approvals';
import {
  detectMaskedHelmValuesYaml,
  formatHelmValuesAsYaml,
  inspectHelmRelease,
  normalizeClusterTargetId,
  type HelmReleaseSummaryDto,
} from '@/api/k8sExtended';
import {
  ACTION_HELM_INSTALL,
  ACTION_HELM_UPGRADE,
  ACTION_K8S_KUBE_SYSTEM_MUTATE,
  HELM_DEPLOY_OP,
  STEP_UP_HELM_INSTALL,
  STEP_UP_HELM_UPGRADE,
  buildHelmDeployApprovalPayload,
  inspectHelmRepoChart,
  installHelmRelease,
  isHelmRendererUnavailableError,
  isKubeSystemNamespace,
  upgradeHelmRelease,
  type HelmChartInspectResponse,
  type HelmChartSummaryDto,
  type HelmDeployDryRunResponse,
  type HelmDeployExecuteResponse,
  type HelmDeployOp,
  type HelmRepoDto,
} from '@/api/k8sOps';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import { formatBytes, isAbortError } from '@/utils/format';

const INPUT_MODE = {
  CHART_VALUES: 'chart_values',
  RENDERED_YAML: 'rendered_yaml',
} as const;
type DeployInputMode = (typeof INPUT_MODE)[keyof typeof INPUT_MODE];

const META_TAB = {
  CHART_YAML: 'chart_yaml',
  VALUES_YAML: 'values_yaml',
  README: 'readme',
} as const;
type MetaTab = (typeof META_TAB)[keyof typeof META_TAB];

const props = withDefaults(
  defineProps<{
    open: boolean;
    mode: HelmDeployOp;
    clusterId?: string;
    defaultNamespace?: string;
    repo?: HelmRepoDto | null;
    chart?: HelmChartSummaryDto | null;
    initialVersion?: string;
    existingRelease?: HelmReleaseSummaryDto | null;
    isAdmin?: boolean;
    requireFourEyes?: boolean;
  }>(),
  {
    clusterId: 'all',
    defaultNamespace: 'default',
    repo: null,
    chart: null,
    initialVersion: '',
    existingRelease: null,
    isAdmin: false,
    requireFourEyes: false,
  },
);

const emit = defineEmits<{
  close: [];
  deployed: [message: string];
}>();

const app = useAppStore();
const auth = useAuthStore();
const uid = useId();
const titleId = `helm-deploy-title-${uid}`;
const nameId = `helm-deploy-name-${uid}`;
const nsId = `helm-deploy-ns-${uid}`;
const descId = `helm-deploy-desc-${uid}`;
const verId = `helm-deploy-ver-${uid}`;

const inputMode = ref<DeployInputMode>(INPUT_MODE.CHART_VALUES);
const metaTab = ref<MetaTab>(META_TAB.VALUES_YAML);
const releaseName = ref('');
const releaseNamespace = ref('default');
const selectedVersion = ref('');
const chartLabel = ref('');
const valuesYaml = ref('');
const renderedManifest = ref('');
const description = ref('');

const inspecting = ref(false);
const chartInfo = ref<HelmChartInspectResponse | null>(null);
const inspectError = ref<string | null>(null);
const loadingReleaseValues = ref(false);
const releaseValuesError = ref<string | null>(null);
const userEditedValues = ref(false);

const dryRunning = ref(false);
const submitting = ref(false);
const dryRunResult = ref<HelmDeployDryRunResponse | null>(null);
const rendererUnavailable = ref(false);
const errorMessage = ref<string | null>(null);
const approvalRequestId = ref('');
const serverRequiresFourEyes = ref(false);
const approvalPayload = ref<Record<string, unknown> | null>(null);

let inspectController: AbortController | null = null;
let releaseController: AbortController | null = null;
let dryRunController: AbortController | null = null;
let inspectEpoch = 0;
let releaseEpoch = 0;
let dryRunEpoch = 0;
let submitEpoch = 0;
let payloadEpoch = 0;
let awaitingStepUp = false;

const isUpgrade = computed(() => props.mode === HELM_DEPLOY_OP.UPGRADE);
const cleanClusterId = computed(() =>
  props.clusterId && props.clusterId !== 'all' ? props.clusterId.trim() : undefined,
);
const isBusy = computed(() => dryRunning.value || submitting.value);
const hasPrivilegedScope = computed(
  () =>
    Boolean(dryRunResult.value?.has_privileged_scope) ||
    isKubeSystemNamespace(releaseNamespace.value),
);
const fourEyesActionKind = computed(() => {
  if (hasPrivilegedScope.value) return ACTION_K8S_KUBE_SYSTEM_MUTATE;
  return isUpgrade.value ? ACTION_HELM_UPGRADE : ACTION_HELM_INSTALL;
});
const targetBinding = computed(() => {
  const cid = normalizeClusterTargetId(cleanClusterId.value);
  return `${cid}:${releaseNamespace.value.trim() || 'default'}:${releaseName.value.trim()}`;
});
const showFourEyes = computed(
  () =>
    props.isAdmin &&
    (serverRequiresFourEyes.value ||
      (!auth.canBypassFourEyes && (props.requireFourEyes || hasPrivilegedScope.value))),
);
const teamChartValuesNeedsRenderedYaml = computed(
  () =>
    showFourEyes.value &&
    inputMode.value === INPUT_MODE.CHART_VALUES &&
    !dryRunResult.value?.manifest_sha256?.trim(),
);

const hasMaskedValues = computed(() => detectMaskedHelmValuesYaml(valuesYaml.value));

const activeMetaText = computed(() => {
  if (!chartInfo.value) return '';
  if (metaTab.value === META_TAB.CHART_YAML) return chartInfo.value.chart_yaml || 'Chart.yaml not available.';
  if (metaTab.value === META_TAB.README) return chartInfo.value.readme_md || 'No README.md packaged in this chart.';
  return chartInfo.value.values_yaml || 'No default values.yaml packaged in this chart.';
});

function cancelPendingStepUp(): void {
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
}

function abortInspect(): void {
  inspectEpoch += 1;
  inspectController?.abort();
  inspectController = null;
  inspecting.value = false;
}

function abortReleaseInspect(): void {
  releaseEpoch += 1;
  releaseController?.abort();
  releaseController = null;
  loadingReleaseValues.value = false;
}

function abortDryRun(): void {
  dryRunEpoch += 1;
  dryRunController?.abort();
  dryRunController = null;
  dryRunning.value = false;
}

function resetState(): void {
  abortInspect();
  abortReleaseInspect();
  abortDryRun();
  submitEpoch += 1;
  payloadEpoch += 1;
  cancelPendingStepUp();
  chartInfo.value = null;
  inspectError.value = null;
  releaseValuesError.value = null;
  userEditedValues.value = false;
  dryRunResult.value = null;
  rendererUnavailable.value = false;
  errorMessage.value = null;
  approvalRequestId.value = '';
  serverRequiresFourEyes.value = false;
  approvalPayload.value = null;
  submitting.value = false;
}

async function recomputeApprovalPayload(): Promise<void> {
  const myEpoch = ++payloadEpoch;
  const name = releaseName.value.trim();
  const ns = releaseNamespace.value.trim() || 'default';
  if (!showFourEyes.value || !name || teamChartValuesNeedsRenderedYaml.value) {
    approvalPayload.value = null;
    return;
  }
  const backendManifestSha = dryRunResult.value?.manifest_sha256?.trim() || '';
  const rawManifest = inputMode.value === INPUT_MODE.RENDERED_YAML ? renderedManifest.value.trim() : '';
  if (!backendManifestSha && !rawManifest) {
    approvalPayload.value = null;
    return;
  }
  const built = await buildHelmDeployApprovalPayload({
    clusterId: cleanClusterId.value ?? null,
    namespace: ns,
    name,
    op: props.mode,
    chart: props.chart?.name || chartLabel.value.trim() || name,
    version: selectedVersion.value.trim() || '0.0.0',
    rawManifest: backendManifestSha ? undefined : rawManifest,
    manifestSha256: backendManifestSha || undefined,
    valuesYaml: valuesYaml.value.trim() ? valuesYaml.value : null,
  });
  if (myEpoch === payloadEpoch) {
    approvalPayload.value = built;
  }
}

async function loadChartArchiveMetadata(): Promise<void> {
  if (!props.open || !props.repo || !props.chart || !selectedVersion.value) return;
  inspectController?.abort();
  const ctrl = new AbortController();
  inspectController = ctrl;
  const myEpoch = ++inspectEpoch;
  const wsAtStart = auth.workspaceId;
  inspecting.value = true;
  inspectError.value = null;

  try {
    const res = await inspectHelmRepoChart(
      props.repo.id,
      props.chart.name,
      selectedVersion.value,
      ctrl.signal,
    );
    if (myEpoch !== inspectEpoch || ctrl.signal.aborted || !props.open || auth.workspaceId !== wsAtStart) return;
    chartInfo.value = res.data;
    if (!isUpgrade.value && !userEditedValues.value && !valuesYaml.value && res.data?.values_yaml) {
      valuesYaml.value = res.data.values_yaml;
    }
  } catch (err) {
    if (isAbortError(err) || myEpoch !== inspectEpoch || !props.open || auth.workspaceId !== wsAtStart) return;
    inspectError.value = err instanceof Error ? err.message : 'Failed to inspect chart archive.';
  } finally {
    if (myEpoch === inspectEpoch) {
      inspecting.value = false;
      if (inspectController === ctrl) inspectController = null;
    }
  }
}

async function loadExistingReleaseValues(): Promise<void> {
  if (!props.open || !props.existingRelease || !isUpgrade.value) return;
  const targetNs = props.existingRelease.namespace;
  const targetName = props.existingRelease.name;
  releaseController?.abort();
  const ctrl = new AbortController();
  releaseController = ctrl;
  const myEpoch = ++releaseEpoch;
  const wsAtStart = auth.workspaceId;
  loadingReleaseValues.value = true;
  releaseValuesError.value = null;

  try {
    const res = await inspectHelmRelease(targetNs, targetName, cleanClusterId.value, ctrl.signal);
    if (
      myEpoch !== releaseEpoch ||
      ctrl.signal.aborted ||
      !props.open ||
      auth.workspaceId !== wsAtStart ||
      props.existingRelease?.name !== targetName ||
      props.existingRelease?.namespace !== targetNs
    ) {
      return;
    }
    const rawYaml = typeof res.data?.values_yaml === 'string' ? res.data.values_yaml.trim() : '';
    const populated = rawYaml || formatHelmValuesAsYaml(res.data?.values);
    if (!userEditedValues.value && populated) {
      valuesYaml.value = populated;
    }
  } catch (err) {
    if (isAbortError(err) || myEpoch !== releaseEpoch || !props.open || auth.workspaceId !== wsAtStart) {
      return;
    }
    releaseValuesError.value =
      err instanceof Error ? err.message : 'Unable to fetch current release values.';
  } finally {
    if (myEpoch === releaseEpoch) {
      loadingReleaseValues.value = false;
      if (releaseController === ctrl) releaseController = null;
    }
  }
}

function switchToRenderedYamlMode(): void {
  inputMode.value = INPUT_MODE.RENDERED_YAML;
  rendererUnavailable.value = false;
  errorMessage.value = null;
}

function buildPayloadBase(dryRun: boolean) {
  const useRendered = inputMode.value === INPUT_MODE.RENDERED_YAML;
  return {
    cluster_id: cleanClusterId.value,
    repo_id: !useRendered ? props.repo?.id : undefined,
    chart: props.chart?.name || chartLabel.value.trim() || undefined,
    version: selectedVersion.value.trim() || undefined,
    values_yaml: valuesYaml.value.trim() ? valuesYaml.value : undefined,
    rendered_manifest: useRendered ? renderedManifest.value : undefined,
    description: description.value.trim() || undefined,
    dry_run: dryRun,
  };
}

async function handleDryRun(): Promise<void> {
  if (!props.isAdmin || isBusy.value) return;
  const name = releaseName.value.trim();
  const ns = releaseNamespace.value.trim() || 'default';
  if (!name) {
    errorMessage.value = 'Release name is required.';
    return;
  }
  if (inputMode.value === INPUT_MODE.RENDERED_YAML && !renderedManifest.value.trim()) {
    errorMessage.value = 'Supply a pre-rendered YAML manifest or switch to Chart Values mode.';
    return;
  }
  abortInspect();
  abortReleaseInspect();
  dryRunController?.abort();
  const ctrl = new AbortController();
  dryRunController = ctrl;
  const myEpoch = ++dryRunEpoch;
  const wsAtStart = auth.workspaceId;
  const isDryRunCurrent = (): boolean =>
    myEpoch === dryRunEpoch && !ctrl.signal.aborted && props.open && auth.workspaceId === wsAtStart;

  dryRunning.value = true;
  errorMessage.value = null;
  rendererUnavailable.value = false;

  try {
    const base = buildPayloadBase(true);
    const res = isUpgrade.value
      ? await upgradeHelmRelease(ns, name, base, undefined, { signal: ctrl.signal })
      : await installHelmRelease({ name, namespace: ns, ...base }, undefined, { signal: ctrl.signal });
    if (!isDryRunCurrent()) return;
    dryRunResult.value = res.data as HelmDeployDryRunResponse;
    void recomputeApprovalPayload();
  } catch (err) {
    if (isAbortError(err) || !isDryRunCurrent()) return;
    if (isHelmRendererUnavailableError(err)) {
      rendererUnavailable.value = true;
    }
    errorMessage.value = err instanceof Error ? err.message : 'Helm dry-run preview failed.';
  } finally {
    if (myEpoch === dryRunEpoch) {
      dryRunning.value = false;
      if (dryRunController === ctrl) dryRunController = null;
    }
  }
}

async function handleSubmitDeploy(): Promise<void> {
  if (!props.isAdmin || isBusy.value) return;
  const name = releaseName.value.trim();
  const ns = releaseNamespace.value.trim() || 'default';
  if (!name) {
    errorMessage.value = 'Release name is required.';
    return;
  }
  if (inputMode.value === INPUT_MODE.RENDERED_YAML && !renderedManifest.value.trim()) {
    errorMessage.value = 'Supply a pre-rendered YAML manifest before deploying.';
    return;
  }
  const aprErr = validateOptionalApprovalUuid(approvalRequestId.value);
  if (aprErr) {
    errorMessage.value = aprErr;
    return;
  }
  abortInspect();
  abortReleaseInspect();
  abortDryRun();
  const mySubmitEpoch = ++submitEpoch;
  const wsAtStart = auth.workspaceId;
  const isSubmitCurrent = (): boolean =>
    mySubmitEpoch === submitEpoch && props.open && auth.workspaceId === wsAtStart;

  submitting.value = true;
  errorMessage.value = null;
  rendererUnavailable.value = false;

  try {
    awaitingStepUp = true;
    let token: string | null = null;
    try {
      token = await app.requestStepUp({
        actionSummary: `${isUpgrade.value ? 'Upgrade' : 'Install'} Helm Release (${ns}/${name})`,
        resourceId: targetBinding.value,
        action: isUpgrade.value ? STEP_UP_HELM_UPGRADE : STEP_UP_HELM_INSTALL,
        targetId: targetBinding.value,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!token || !isSubmitCurrent()) return;

    const base = buildPayloadBase(false);
    const res = isUpgrade.value
      ? await upgradeHelmRelease(ns, name, base, token, {
          approvalRequestId: approvalRequestId.value.trim() || undefined,
        })
      : await installHelmRelease({ name, namespace: ns, ...base }, token, {
          approvalRequestId: approvalRequestId.value.trim() || undefined,
        });
    if (!isSubmitCurrent()) return;
    const out = res.data as HelmDeployExecuteResponse;
    const msg = `${isUpgrade.value ? 'Upgraded' : 'Installed'} Helm release "${out.namespace}/${out.name}" (v${out.revision}, ${out.applied_resources} resources).`;
    emit('deployed', msg);
    emit('close');
  } catch (err) {
    if (!isSubmitCurrent()) return;
    if (isHelmRendererUnavailableError(err)) {
      rendererUnavailable.value = true;
    }
    if (isFourEyesApprovalRequiredError(err)) {
      serverRequiresFourEyes.value = true;
      void recomputeApprovalPayload();
    }
    errorMessage.value = err instanceof Error ? err.message : 'Helm deployment failed.';
  } finally {
    if (mySubmitEpoch === submitEpoch) {
      submitting.value = false;
    }
  }
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open && !isBusy.value && !app.stepUpPrompt) {
    event.preventDefault();
    emit('close');
  }
}

watch(
  [
    () => props.open,
    () => props.mode,
    () => props.repo?.id,
    () => props.chart?.name,
    () => props.existingRelease?.name,
    () => props.existingRelease?.namespace,
  ],
  ([isOpen]) => {
    resetState();
    if (isOpen) {
      window.addEventListener('keydown', onKeydown);
      if (props.existingRelease && isUpgrade.value) {
        releaseName.value = props.existingRelease.name;
        releaseNamespace.value = props.existingRelease.namespace;
        chartLabel.value = props.existingRelease.chart;
        selectedVersion.value = props.existingRelease.chart_version;
        inputMode.value = props.repo && props.chart ? INPUT_MODE.CHART_VALUES : INPUT_MODE.RENDERED_YAML;
      } else {
        releaseName.value = props.chart?.name ?? '';
        releaseNamespace.value =
          props.defaultNamespace && props.defaultNamespace !== 'all' ? props.defaultNamespace : 'default';
        chartLabel.value = props.chart?.name ?? '';
        selectedVersion.value = props.initialVersion || props.chart?.latest_version || '';
        inputMode.value = props.repo && props.chart ? INPUT_MODE.CHART_VALUES : INPUT_MODE.RENDERED_YAML;
      }
      valuesYaml.value = '';
      renderedManifest.value = '';
      description.value = '';
      if (props.repo && props.chart && selectedVersion.value) {
        void loadChartArchiveMetadata();
      }
      if (props.existingRelease && isUpgrade.value) {
        void loadExistingReleaseValues();
      }
    } else {
      window.removeEventListener('keydown', onKeydown);
    }
  },
  { immediate: true },
);

watch(
  [releaseName, releaseNamespace, selectedVersion, chartLabel, valuesYaml, renderedManifest, inputMode, dryRunResult, showFourEyes],
  () => {
    void recomputeApprovalPayload();
  },
);

watch(
  () => auth.workspaceId,
  () => {
    resetState();
  },
);

onBeforeUnmount(() => {
  window.removeEventListener('keydown', onKeydown);
  resetState();
});

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown);
  resetState();
});
</script>

<template>
  <Teleport to="body">
    <div v-if="open" class="modal-backdrop" @click.self="!isBusy && emit('close')">
      <section class="modal-dialog deploy-dialog" role="dialog" aria-modal="true" :aria-labelledby="titleId" data-testid="helm-chart-deploy-modal">
        <header class="modal-head">
          <div class="head-meta">
            <h2 :id="titleId" class="modal-title">
              {{ !isAdmin ? 'Inspect Helm Chart Archive' : isUpgrade ? 'Upgrade Helm v3 Release' : 'Install Helm v3 Release' }}
            </h2>
            <span class="sub-copy font-mono">
              {{ repo ? `${repo.name}/${chart?.name ?? chartLabel}` : 'Direct Chart or Pre-Rendered Manifest Deploy' }}
            </span>
          </div>
          <button type="button" class="btn btn-ghost icon-btn" aria-label="Close Helm deploy modal" :disabled="isBusy" @click="emit('close')">
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div v-if="rendererUnavailable" class="conflict-banner" role="alert" data-testid="helm-renderer-unavailable-banner">
          <BaseIcon name="alert-triangle" :size="15" />
          <span class="banner-copy">
            Server <code>HELM_BIN_PATH</code> renderer is not configured. Switch to Pre-Rendered YAML mode to deploy manifests directly without losing your form draft.
          </span>
          <button
            type="button"
            class="btn btn-primary btn-xs"
            data-testid="helm-switch-rendered-btn"
            @click="switchToRenderedYamlMode"
          >
            Switch to Pre-Rendered YAML
          </button>
        </div>

        <div v-if="errorMessage && !rendererUnavailable" class="alert-banner" role="alert" data-testid="helm-deploy-error-banner">
          <BaseIcon name="alert-circle" :size="15" />
          <span class="banner-copy">{{ errorMessage }}</span>
        </div>

        <!-- Release Target Fields -->
        <div class="form-grid">
          <div class="field-group">
            <label :for="nameId" class="field-label">Release Name</label>
            <input
              :id="nameId"
              v-model="releaseName"
              type="text"
              class="input input-sm font-mono"
              placeholder="my-release"
              data-testid="helm-deploy-name-input"
              :disabled="isBusy || isUpgrade"
            />
          </div>
          <div class="field-group">
            <label :for="nsId" class="field-label">Namespace</label>
            <input
              :id="nsId"
              v-model="releaseNamespace"
              type="text"
              class="input input-sm font-mono"
              placeholder="default"
              data-testid="helm-deploy-ns-input"
              :disabled="isBusy || isUpgrade"
            />
          </div>
          <div v-if="chart && chart.versions.length > 0" class="field-group">
            <label :for="verId" class="field-label">Chart Version</label>
            <select
              :id="verId"
              v-model="selectedVersion"
              class="select select-sm font-mono"
              data-testid="helm-deploy-version-select"
              :disabled="isBusy"
              @change="loadChartArchiveMetadata"
            >
              <option v-for="v in chart.versions" :key="v.version" :value="v.version">{{ v.version }}</option>
            </select>
          </div>
          <div class="field-group">
            <label :for="descId" class="field-label">Release Description (Optional)</label>
            <input
              :id="descId"
              v-model="description"
              type="text"
              class="input input-sm"
              placeholder="Deploy via control plane"
              data-testid="helm-deploy-desc-input"
              :disabled="isBusy"
            />
          </div>
        </div>

        <!-- Chart Metadata Inspector (Chart.yaml / values.yaml / README.md) -->
        <section v-if="repo && chart" class="meta-box" data-testid="helm-chart-meta-box">
          <div class="meta-head">
            <div class="segmented-control" role="group" aria-label="Chart archive files">
              <button type="button" class="segmented-btn" :class="{ 'is-active': metaTab === META_TAB.VALUES_YAML }" @click="metaTab = META_TAB.VALUES_YAML">
                values.yaml
              </button>
              <button type="button" class="segmented-btn" :class="{ 'is-active': metaTab === META_TAB.CHART_YAML }" @click="metaTab = META_TAB.CHART_YAML">
                Chart.yaml
              </button>
              <button type="button" class="segmented-btn" :class="{ 'is-active': metaTab === META_TAB.README }" @click="metaTab = META_TAB.README">
                README.md
              </button>
            </div>
            <div class="meta-badges">
              <span v-if="chartInfo" class="sub-copy font-mono">
                {{ formatBytes(chartInfo.size_bytes ?? 0) }} · sha:{{ (chartInfo.digest_sha256 ?? '').slice(0, 10) }}
              </span>
              <button
                v-if="chartInfo?.values_yaml && inputMode === INPUT_MODE.CHART_VALUES"
                type="button"
                class="btn btn-ghost btn-xs"
                @click="userEditedValues = true; valuesYaml = chartInfo.values_yaml ?? ''"
              >
                Use Default Values
              </button>
            </div>
          </div>
          <div v-if="inspecting" class="sub-copy">Downloading &amp; verifying chart .tgz archive...</div>
          <div v-else-if="inspectError" class="sub-copy text-danger">{{ inspectError }}</div>
          <pre v-else-if="chartInfo" class="meta-pre font-mono">{{ activeMetaText }}</pre>
        </section>

        <!-- Dual Render Mode Switcher -->
        <div class="mode-bar">
          <span class="field-label">Render Mode</span>
          <div class="segmented-control" role="group" aria-label="Helm render mode">
            <button
              type="button"
              class="segmented-btn"
              :class="{ 'is-active': inputMode === INPUT_MODE.CHART_VALUES }"
              data-testid="helm-mode-values-btn"
              :disabled="isBusy || !repo"
              @click="inputMode = INPUT_MODE.CHART_VALUES"
            >
              Chart Values (HELM_BIN_PATH)
            </button>
            <button
              type="button"
              class="segmented-btn"
              :class="{ 'is-active': inputMode === INPUT_MODE.RENDERED_YAML }"
              data-testid="helm-mode-rendered-btn"
              :disabled="isBusy"
              @click="inputMode = INPUT_MODE.RENDERED_YAML"
            >
              Pre-Rendered YAML Manifest
            </button>
          </div>
        </div>

        <div v-if="inputMode === INPUT_MODE.CHART_VALUES" class="field-group">
          <div class="meta-head">
            <label class="field-label">Override values.yaml</label>
            <span v-if="loadingReleaseValues" class="sub-copy font-mono">Loading current release values...</span>
            <span v-else-if="releaseValuesError" class="sub-copy text-danger">{{ releaseValuesError }}</span>
          </div>
          <div v-if="hasMaskedValues" class="conflict-banner" role="alert" data-testid="helm-masked-values-warning">
            <BaseIcon name="alert-triangle" :size="15" />
            <span class="banner-copy">
              Redacted secret values (<code>***</code>) detected in values YAML. Replace or remove masked keys before upgrading so live Kubernetes secrets are not overwritten with <code>***</code>.
            </span>
          </div>
          <textarea
            v-model="valuesYaml"
            rows="6"
            class="textarea font-mono text-xs"
            placeholder="replicaCount: 2"
            data-testid="helm-deploy-values-input"
            spellcheck="false"
            :disabled="isBusy"
            @input="userEditedValues = true"
          />
        </div>

        <div v-else class="field-group">
          <label class="field-label">Pre-Rendered Kubernetes YAML Manifest (Multi-Doc Supported)</label>
          <textarea
            v-model="renderedManifest"
            rows="7"
            class="textarea font-mono text-xs"
            placeholder="apiVersion: v1&#10;kind: ConfigMap&#10;metadata:&#10;  name: app-cfg"
            data-testid="helm-deploy-manifest-input"
            spellcheck="false"
            :disabled="isBusy"
          />
        </div>

        <!-- Dry-Run Diff Preview -->
        <section v-if="dryRunResult" class="dryrun-card" data-testid="helm-deploy-diff-list">
          <div class="meta-head">
            <div class="meta-badges">
              <span class="badge badge-k8s">Dry-Run v{{ dryRunResult.next_revision }}</span>
              <span class="badge badge-neutral font-mono">{{ dryRunResult.renderer }}</span>
              <span v-if="dryRunResult.has_privileged_scope" class="badge badge-amber">Privileged Scope</span>
            </div>
            <span class="sub-copy font-mono">{{ dryRunResult.diff.length }} resource(s)</span>
          </div>
          <div class="diff-list">
            <div v-for="doc in dryRunResult.diff" :key="`${doc.kind}:${doc.namespace ?? '_'}:${doc.name}`" class="diff-row font-mono">
              <span class="badge" :class="doc.changed ? 'badge-teal' : 'badge-neutral'">{{ doc.action }}</span>
              <span>{{ doc.kind }}/{{ doc.namespace ? `${doc.namespace}/` : '' }}{{ doc.name }}</span>
            </div>
          </div>
        </section>

        <div v-if="teamChartValuesNeedsRenderedYaml" class="conflict-banner" role="status" data-testid="helm-four-eyes-rendered-hint">
          <BaseIcon name="alert-triangle" :size="15" />
          <span class="banner-copy">
            Team 4-Eyes peer approval hashes the exact raw manifest bytes. Switch to Pre-Rendered YAML Manifest mode so the 4-Eyes digest matches the server 1:1.
          </span>
          <button
            type="button"
            class="btn btn-primary btn-xs"
            data-testid="helm-four-eyes-switch-rendered-btn"
            :disabled="isBusy"
            @click="switchToRenderedYamlMode"
          >
            Switch to Pre-Rendered YAML
          </button>
        </div>

        <FourEyesApprovalBar
          v-if="showFourEyes"
          v-model="approvalRequestId"
          :action-kind="fourEyesActionKind"
          :target-id="targetBinding"
          :target-label="`${releaseNamespace}/${releaseName}`"
          :payload="approvalPayload"
          :mandatory="requireFourEyes || serverRequiresFourEyes || hasPrivilegedScope"
          input-test-id="helm-deploy-approval-input"
          :disabled="isBusy || teamChartValuesNeedsRenderedYaml"
        />

        <footer class="modal-footer">
          <span v-if="!isAdmin" class="sub-copy readonly-hint" data-testid="helm-deploy-readonly-hint">
            Read-only chart inspection (Admin role required to install or upgrade Helm releases).
          </span>
          <button type="button" class="btn btn-secondary" :disabled="isBusy" @click="emit('close')">
            {{ isAdmin ? 'Cancel' : 'Close' }}
          </button>
          <button
            v-if="isAdmin"
            type="button"
            class="btn btn-secondary"
            data-testid="helm-deploy-dryrun-btn"
            :disabled="isBusy || !releaseName.trim()"
            @click="handleDryRun"
          >
            <span v-if="dryRunning" class="spinner" aria-hidden="true" />
            <span>{{ dryRunning ? 'Rendering...' : 'Dry-Run Diff' }}</span>
          </button>
          <button
            v-if="isAdmin"
            type="button"
            class="btn btn-primary"
            data-testid="helm-deploy-submit-btn"
            :disabled="isBusy || !releaseName.trim()"
            @click="handleSubmitDeploy"
          >
            <span v-if="submitting" class="spinner" aria-hidden="true" />
            <span>{{ submitting ? 'Deploying...' : isUpgrade ? 'Upgrade Release' : 'Install Release' }}</span>
          </button>
        </footer>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.deploy-dialog { width: min(820px, 95vw); max-height: 92vh; overflow-y: auto; display: flex; flex-direction: column; gap: 12px; }
.modal-head, .meta-head, .mode-bar { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
.head-meta { display: flex; flex-direction: column; gap: 2px; min-width: 0; flex: 1; }
.modal-title { margin: 0; font-size: var(--text-title-sm); font-weight: 600; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.text-danger { color: var(--color-status-offline); }
.banner-copy { flex: 1; min-width: 0; }
.conflict-banner { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; padding: 10px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); font-size: var(--text-caption); }
.form-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
.meta-box, .dryrun-card { display: flex; flex-direction: column; gap: 8px; padding: 12px; border-radius: var(--rounded-md); background-color: var(--surface-1); border: 1px solid var(--color-border-subtle); }
.meta-badges { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.meta-pre { margin: 0; padding: 8px 10px; max-height: 150px; overflow: auto; border-radius: var(--rounded-sm); background-color: var(--bg-terminal); border: 1px solid var(--color-border-subtle); font-size: 11px; line-height: 1.45; white-space: pre-wrap; word-break: break-word; }
.diff-list { display: flex; flex-direction: column; gap: 6px; max-height: 160px; overflow-y: auto; }
.diff-row { display: flex; align-items: center; gap: 8px; font-size: 12px; }
.modal-footer { display: flex; justify-content: flex-end; align-items: center; gap: 8px; flex-wrap: wrap; padding-top: 10px; border-top: 1px solid var(--color-border-subtle); }
.readonly-hint { margin-right: auto; }
@media (max-width: 767.98px) {
  .form-grid { grid-template-columns: minmax(0, 1fr); }
}
</style>
