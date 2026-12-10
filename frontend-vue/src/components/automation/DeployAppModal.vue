<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onUnmounted, ref, useId, watch } from 'vue';
import { APPROVAL_UUID_REGEX } from '@/api/approvals';
import {
  ACTION_DEPLOY_APP_MUTATE,
  DEFAULT_COMPOSE_PATH,
  DEFAULT_DEPLOY_BRANCH,
  DEFAULT_DEPLOY_CONTEXT_DIR,
  DEFAULT_DOCKERFILE_PATH,
  DEPLOY_BUILD_KIND,
  buildDeployAppCreateApprovalPayload,
  buildDeployAppUpdateApprovalPayload,
  createDeployApp,
  deriveDeploySlug,
  isPrivilegedDeployConfig,
  updateDeployApp,
  type CreateDeployAppRequest,
  type DeployAppDto,
  type DeployBuildKind,
  type UpdateDeployAppRequest,
} from '@/api/deployApps';
import type { ClusterKind, ClusterSummaryDto, HostSummaryDto } from '@/api/hosts';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import { isAbortError } from '@/utils/format';

const K8S_CLUSTER_KIND: ClusterKind = 'kubernetes';

const props = defineProps<{
  open: boolean;
  app: DeployAppDto | null;
  hosts: HostSummaryDto[];
  clusters: ClusterSummaryDto[];
}>();

const emit = defineEmits<{
  close: [];
  saved: [app: DeployAppDto];
}>();

const auth = useAuthStore();
const appStore = useAppStore();
const uid = useId();
const titleId = `deploy-modal-title-${uid}`;
const nameId = `deploy-name-${uid}`;
const slugId = `deploy-slug-${uid}`;
const kindId = `deploy-kind-${uid}`;
const nodeIdField = `deploy-node-${uid}`;
const clusterIdField = `deploy-cluster-${uid}`;
const nsId = `deploy-ns-${uid}`;
const repoId = `deploy-repo-${uid}`;
const branchId = `deploy-branch-${uid}`;
const gitUserId = `deploy-gituser-${uid}`;
const tokenId = `deploy-token-${uid}`;
const buildPathId = `deploy-bpath-${uid}`;
const ctxDirId = `deploy-ctx-${uid}`;
const targetPortId = `deploy-tport-${uid}`;
const hostPortId = `deploy-hport-${uid}`;
const domainId = `deploy-domain-${uid}`;

const closeBtnRef = ref<HTMLButtonElement | null>(null);
const name = ref('');
const slug = ref('');
const slugEditedManually = ref(false);
const buildKind = ref<DeployBuildKind>(DEPLOY_BUILD_KIND.DOCKERFILE);
const nodeId = ref('');
const clusterId = ref('');
const k8sNamespace = ref('default');
const repoUrl = ref('');
const branch = ref(DEFAULT_DEPLOY_BRANCH);
const gitUsername = ref('');
const clearGitUsername = ref(false);
const deployToken = ref('');
const revealToken = ref(false);
const clearDeployToken = ref(false);
const dockerfilePath = ref(DEFAULT_DOCKERFILE_PATH);
const composePath = ref(DEFAULT_COMPOSE_PATH);
const manifestPath = ref('deploy/manifest.yaml');
const buildContextDir = ref(DEFAULT_DEPLOY_CONTEXT_DIR);
const targetPort = ref<string | number>('');
const hostPort = ref<string | number>('');
const clearPorts = ref(false);
const publicDomain = ref('');
const clearPublicDomain = ref(false);
const allowBindMounts = ref(false);
const autoDeploy = ref(false);
const requireApproval = ref(false);
const approvalRequestId = ref('');

const submitting = ref(false);
const errorMessage = ref<string | null>(null);

let submitController: AbortController | null = null;
let submitEpoch = 0;
let awaitingStepUp = false;
let previousFocused: HTMLElement | null = null;

const isEditMode = computed(() => Boolean(props.app));
const k8sClusters = computed(() => props.clusters.filter((c) => c.kind === K8S_CLUSTER_KIND));
const isK8sKind = computed(() => buildKind.value === DEPLOY_BUILD_KIND.K8S_MANIFEST);
const isComposeKind = computed(() => buildKind.value === DEPLOY_BUILD_KIND.COMPOSE);
const isDockerfileKind = computed(() => buildKind.value === DEPLOY_BUILD_KIND.DOCKERFILE);

function parseOptPort(raw: string | number | null | undefined): number | null {
  const t = String(raw ?? '').trim();
  if (!t || !/^\d+$/.test(t)) return null;
  const n = Number.parseInt(t, 10);
  return Number.isInteger(n) && n >= 1 && n <= 65535 ? n : null;
}

const nextSpecPrivileged = computed(() =>
  isPrivilegedDeployConfig({
    allow_bind_mounts: !isK8sKind.value && allowBindMounts.value,
    k8s_namespace: isK8sKind.value ? k8sNamespace.value : null,
  }),
);

const requiresGovernance = computed(() => {
  if (nextSpecPrivileged.value) return true;
  if (!props.app) return false;
  return isPrivilegedDeployConfig(props.app) || props.app.require_approval;
});

const blockedByNonAdmin = computed(() => requiresGovernance.value && !auth.isAdmin);

const approvalPayload = computed<Record<string, unknown> | null>(() => {
  if (!requiresGovernance.value) return null;
  const ex = isEditMode.value ? props.app : null;
  const specInput = {
    slug: ex ? ex.slug : slug.value.trim(),
    build_kind: buildKind.value,
    node_id: nodeId.value.trim() || ex?.node_id || null,
    cluster_id: isK8sKind.value ? clusterId.value.trim() || ex?.cluster_id || null : null,
    k8s_namespace: isK8sKind.value ? k8sNamespace.value.trim() || ex?.k8s_namespace || null : null,
    repo_url: repoUrl.value.trim(),
    branch: branch.value.trim() || ex?.branch || DEFAULT_DEPLOY_BRANCH,
    dockerfile_path: isDockerfileKind.value ? dockerfilePath.value.trim() || ex?.dockerfile_path || DEFAULT_DOCKERFILE_PATH : null,
    compose_path: isComposeKind.value ? composePath.value.trim() || ex?.compose_path || DEFAULT_COMPOSE_PATH : null,
    manifest_path: isK8sKind.value ? manifestPath.value.trim() || ex?.manifest_path || null : null,
    build_context_dir: buildContextDir.value.trim() || ex?.build_context_dir || DEFAULT_DEPLOY_CONTEXT_DIR,
    allow_bind_mounts: !isK8sKind.value && allowBindMounts.value,
    auto_deploy: autoDeploy.value,
    require_approval: requireApproval.value,
    target_port: clearPorts.value ? null : parseOptPort(targetPort.value) ?? ex?.target_port ?? null,
    host_port: clearPorts.value ? null : parseOptPort(hostPort.value) ?? ex?.host_port ?? null,
  };
  return ex
    ? buildDeployAppUpdateApprovalPayload(ex.id, specInput)
    : buildDeployAppCreateApprovalPayload(specInput);
});

const approvalTargetId = computed(() =>
  isEditMode.value && props.app ? props.app.id : slug.value.trim(),
);

const validationError = computed<string | null>(() => {
  if (blockedByNonAdmin.value) {
    return 'Workspace Admin privileges are required for privileged or approval-gated deploy apps.';
  }
  if (!name.value.trim()) return 'Application name is required.';
  const cleanSlug = isEditMode.value && props.app ? props.app.slug : slug.value.trim();
  if (!/^[a-z0-9](?:[a-z0-9-]{0,46}[a-z0-9])?$/.test(cleanSlug)) {
    return 'Slug must be 1-48 lowercase alphanumeric characters or hyphens.';
  }
  if (!repoUrl.value.trim().startsWith('https://')) {
    return 'Repository URL must be a valid HTTPS URL.';
  }
  if (!branch.value.trim()) return 'Git branch is required.';
  if (isK8sKind.value) {
    if (!clusterId.value.trim()) return 'Select a target Kubernetes cluster.';
    if (!k8sNamespace.value.trim()) return 'Kubernetes namespace is required.';
    if (!manifestPath.value.trim()) return 'Manifest path is required.';
  } else if (!nodeId.value.trim()) {
    return 'Select a target Docker host node.';
  }
  if (!clearPorts.value) {
    const rawTargetPort = String(targetPort.value ?? '').trim();
    const rawHostPort = String(hostPort.value ?? '').trim();
    const parsedTargetPort = parseOptPort(rawTargetPort);
    const parsedHostPort = parseOptPort(rawHostPort);
    if (rawTargetPort && parsedTargetPort === null) {
      return 'Target port must be between 1 and 65535.';
    }
    if (rawHostPort && parsedHostPort === null) {
      return 'Host port must be between 1 and 65535.';
    }
    const effTarget = parsedTargetPort ?? (isEditMode.value ? props.app?.target_port ?? null : null);
    if (rawHostPort && effTarget === null) {
      return 'Host port requires a target port.';
    }
  }
  if (requiresGovernance.value && !auth.canBypassFourEyes) {
    if (!APPROVAL_UUID_REGEX.test(approvalRequestId.value.trim())) {
      return 'Approved 4-Eyes ticket UUID is required in Team 4-Eyes mode.';
    }
  }
  return null;
});

function wipeSecrets(): void {
  deployToken.value = '';
  revealToken.value = false;
  approvalRequestId.value = '';
}

function abortActiveSubmit(): void {
  submitEpoch += 1;
  submitController?.abort();
  submitController = null;
  submitting.value = false;
  if (awaitingStepUp) {
    awaitingStepUp = false;
    appStore.cancelStepUp();
  }
}

function hydrateFromProps(): void {
  wipeSecrets();
  errorMessage.value = null;
  clearGitUsername.value = false;
  clearDeployToken.value = false;
  clearPorts.value = false;
  clearPublicDomain.value = false;
  if (props.app) {
    name.value = props.app.name;
    slug.value = props.app.slug;
    slugEditedManually.value = true;
    buildKind.value = props.app.build_kind;
    nodeId.value = props.app.node_id ?? '';
    clusterId.value = props.app.cluster_id ?? '';
    k8sNamespace.value = props.app.k8s_namespace ?? 'default';
    repoUrl.value = props.app.repo_url;
    branch.value = props.app.branch || DEFAULT_DEPLOY_BRANCH;
    gitUsername.value = props.app.git_username ?? '';
    dockerfilePath.value = props.app.dockerfile_path ?? DEFAULT_DOCKERFILE_PATH;
    composePath.value = props.app.compose_path ?? DEFAULT_COMPOSE_PATH;
    manifestPath.value = props.app.manifest_path ?? 'deploy/manifest.yaml';
    buildContextDir.value = props.app.build_context_dir || DEFAULT_DEPLOY_CONTEXT_DIR;
    targetPort.value = props.app.target_port ? String(props.app.target_port) : '';
    hostPort.value = props.app.host_port ? String(props.app.host_port) : '';
    publicDomain.value = props.app.public_domain ?? '';
    allowBindMounts.value = props.app.allow_bind_mounts;
    autoDeploy.value = props.app.auto_deploy;
    requireApproval.value = props.app.require_approval;
  } else {
    name.value = '';
    slug.value = '';
    slugEditedManually.value = false;
    buildKind.value = DEPLOY_BUILD_KIND.DOCKERFILE;
    nodeId.value = props.hosts[0]?.id ?? '';
    clusterId.value = k8sClusters.value[0]?.id ?? '';
    k8sNamespace.value = 'default';
    repoUrl.value = '';
    branch.value = DEFAULT_DEPLOY_BRANCH;
    gitUsername.value = '';
    dockerfilePath.value = DEFAULT_DOCKERFILE_PATH;
    composePath.value = DEFAULT_COMPOSE_PATH;
    manifestPath.value = 'deploy/manifest.yaml';
    buildContextDir.value = DEFAULT_DEPLOY_CONTEXT_DIR;
    targetPort.value = '';
    hostPort.value = '';
    publicDomain.value = '';
    allowBindMounts.value = false;
    autoDeploy.value = false;
    requireApproval.value = false;
  }
}

function handleNameInput(event: Event): void {
  const val = (event.target as HTMLInputElement | null)?.value ?? '';
  name.value = val;
  if (!isEditMode.value && !slugEditedManually.value) {
    slug.value = deriveDeploySlug(val);
  }
}

function handleSlugInput(event: Event): void {
  slugEditedManually.value = true;
  slug.value = (event.target as HTMLInputElement | null)?.value ?? '';
}

function handleClose(): void {
  if (submitting.value) return;
  abortActiveSubmit();
  wipeSecrets();
  errorMessage.value = null;
  emit('close');
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open && !submitting.value && !appStore.stepUpPrompt) {
    event.preventDefault();
    handleClose();
  }
}

watch(
  () => [props.open, props.app?.id] as const,
  async ([isOpen]) => {
    if (isOpen) {
      previousFocused = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      hydrateFromProps();
      window.addEventListener('keydown', onKeydown);
      await nextTick();
      closeBtnRef.value?.focus();
    } else {
      abortActiveSubmit();
      wipeSecrets();
      window.removeEventListener('keydown', onKeydown);
      previousFocused?.focus();
      previousFocused = null;
    }
  },
  { immediate: true },
);

watch(
  () => auth.workspaceId,
  () => {
    abortActiveSubmit();
    wipeSecrets();
  },
);

watch(isK8sKind, (k8s) => {
  if (k8s) {
    allowBindMounts.value = false;
    if (!clusterId.value && k8sClusters.value[0]) clusterId.value = k8sClusters.value[0].id;
  } else if (!nodeId.value && props.hosts[0]) {
    nodeId.value = props.hosts[0].id;
  }
});

onBeforeUnmount(() => {
  abortActiveSubmit();
  wipeSecrets();
});

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown);
  abortActiveSubmit();
  wipeSecrets();
});

async function handleSubmit(): Promise<void> {
  if (submitting.value || validationError.value) return;
  if (requiresGovernance.value && !auth.isAdmin) {
    errorMessage.value = 'Workspace Admin role is required for privileged or approval-gated deploy apps.';
    return;
  }

  submitting.value = true;
  errorMessage.value = null;
  submitEpoch += 1;
  const myEpoch = submitEpoch;
  submitController?.abort();
  const ctrl = new AbortController();
  submitController = ctrl;

  const cleanApproval = approvalRequestId.value.trim() || undefined;
  const tokenDraft = deployToken.value.trim();

  try {
    let stepUpToken: string | undefined;
    if (requiresGovernance.value) {
      awaitingStepUp = true;
      try {
        const tok = await appStore.requestStepUp({
          actionSummary: isEditMode.value
            ? `Update Deploy App (${props.app?.slug ?? name.value.trim()})`
            : `Create Privileged Deploy App (${slug.value.trim()})`,
          resourceId: approvalTargetId.value,
          action: ACTION_DEPLOY_APP_MUTATE,
          targetId: approvalTargetId.value,
        });
        if (!tok || myEpoch !== submitEpoch) return;
        stepUpToken = tok;
      } finally {
        awaitingStepUp = false;
      }
    }

    const parsedTargetPort = parseOptPort(targetPort.value);
    const parsedHostPort = parseOptPort(hostPort.value);
    let savedDto: DeployAppDto;
    if (isEditMode.value && props.app) {
      const req: UpdateDeployAppRequest = {
        name: name.value.trim(),
        repo_url: repoUrl.value.trim(),
        branch: branch.value.trim(),
        build_context_dir: buildContextDir.value.trim() || DEFAULT_DEPLOY_CONTEXT_DIR,
        auto_deploy: autoDeploy.value,
        require_approval: requireApproval.value,
        ...(isK8sKind.value
          ? {
              cluster_id: clusterId.value.trim(),
              k8s_namespace: k8sNamespace.value.trim().toLowerCase(),
              manifest_path: manifestPath.value.trim(),
              ...(nodeId.value.trim() ? { node_id: nodeId.value.trim() } : {}),
            }
          : {
              node_id: nodeId.value.trim(),
              allow_bind_mounts: allowBindMounts.value,
              ...(isDockerfileKind.value
                ? { dockerfile_path: dockerfilePath.value.trim() || DEFAULT_DOCKERFILE_PATH }
                : { compose_path: composePath.value.trim() || DEFAULT_COMPOSE_PATH }),
            }),
        ...(clearGitUsername.value
          ? { clear_git_username: true }
          : gitUsername.value.trim()
            ? { git_username: gitUsername.value.trim() }
            : {}),
        ...(clearDeployToken.value
          ? { clear_deploy_token: true }
          : tokenDraft
            ? { deploy_token: tokenDraft }
            : {}),
        ...(clearPorts.value
          ? { clear_ports: true }
          : {
              ...(parsedTargetPort !== null ? { target_port: parsedTargetPort } : {}),
              ...(parsedHostPort !== null ? { host_port: parsedHostPort } : {}),
            }),
        ...(clearPublicDomain.value
          ? { clear_public_domain: true }
          : publicDomain.value.trim()
            ? { public_domain: publicDomain.value.trim() }
            : {}),
      };
      const res = await updateDeployApp(props.app.id, req, stepUpToken, {
        approvalRequestId: cleanApproval,
        signal: ctrl.signal,
      });
      savedDto = res.data;
    } else {
      const req: CreateDeployAppRequest = {
        name: name.value.trim(),
        slug: slug.value.trim(),
        build_kind: buildKind.value,
        repo_url: repoUrl.value.trim(),
        branch: branch.value.trim() || DEFAULT_DEPLOY_BRANCH,
        build_context_dir: buildContextDir.value.trim() || DEFAULT_DEPLOY_CONTEXT_DIR,
        auto_deploy: autoDeploy.value,
        require_approval: requireApproval.value,
        ...(isK8sKind.value
          ? {
              cluster_id: clusterId.value.trim(),
              k8s_namespace: k8sNamespace.value.trim().toLowerCase(),
              manifest_path: manifestPath.value.trim(),
              ...(nodeId.value.trim() ? { node_id: nodeId.value.trim() } : {}),
            }
          : {
              node_id: nodeId.value.trim(),
              allow_bind_mounts: allowBindMounts.value,
              ...(isDockerfileKind.value
                ? { dockerfile_path: dockerfilePath.value.trim() || DEFAULT_DOCKERFILE_PATH }
                : { compose_path: composePath.value.trim() || DEFAULT_COMPOSE_PATH }),
            }),
        ...(gitUsername.value.trim() ? { git_username: gitUsername.value.trim() } : {}),
        ...(tokenDraft ? { deploy_token: tokenDraft } : {}),
        ...(parsedTargetPort !== null ? { target_port: parsedTargetPort } : {}),
        ...(parsedHostPort !== null ? { host_port: parsedHostPort } : {}),
        ...(publicDomain.value.trim() ? { public_domain: publicDomain.value.trim() } : {}),
      };
      const res = await createDeployApp(req, stepUpToken, {
        approvalRequestId: cleanApproval,
        signal: ctrl.signal,
      });
      savedDto = res.data;
    }

    if (myEpoch !== submitEpoch || ctrl.signal.aborted) return;
    wipeSecrets();
    emit('saved', savedDto);
  } catch (err) {
    if (isAbortError(err) || myEpoch !== submitEpoch) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to save deploy application.';
  } finally {
    if (myEpoch === submitEpoch) submitting.value = false;
  }
}
</script>

<template>
  <Teleport to="body">
    <div v-if="open" class="modal-backdrop" @click.self="handleClose">
      <section class="modal-dialog deploy-modal" role="dialog" aria-modal="true" :aria-labelledby="titleId">
        <header class="modal-head">
          <div>
            <h2 :id="titleId" class="modal-title">
              {{ isEditMode ? `Edit Deploy App · ${app?.slug}` : 'New Git Deploy Application' }}
            </h2>
            <p class="modal-sub">Zero-SSH Git-to-Deploy CI/CD pipeline (Dockerfile, Compose, or K8s Manifest).</p>
          </div>
          <button ref="closeBtnRef" type="button" class="btn btn-ghost btn-xs icon-btn" aria-label="Close modal" :disabled="submitting" @click="handleClose">
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div v-if="errorMessage" class="alert-banner modal-alert" role="alert">
          <BaseIcon name="alert-circle" :size="16" />
          <span>{{ errorMessage }}</span>
        </div>

        <form class="deploy-form" @submit.prevent="handleSubmit">
          <div class="form-grid-2">
            <div class="field-group">
              <label :for="nameId" class="field-label">Application Name</label>
              <input :id="nameId" :value="name" type="text" class="input" placeholder="Web API" maxlength="128" data-testid="deploy-app-name-input" :disabled="submitting" @input="handleNameInput" />
            </div>
            <div class="field-group">
              <label :for="slugId" class="field-label">Slug (Immutable)</label>
              <input :id="slugId" :value="slug" type="text" class="input font-mono" placeholder="web-api" maxlength="48" data-testid="deploy-app-slug-input" :disabled="submitting || isEditMode" @input="handleSlugInput" />
            </div>
          </div>

          <div class="form-grid-2">
            <div class="field-group">
              <label :for="kindId" class="field-label">Build Kind</label>
              <select :id="kindId" v-model="buildKind" class="select" data-testid="deploy-app-kind-select" :disabled="submitting || isEditMode">
                <option :value="DEPLOY_BUILD_KIND.DOCKERFILE">Dockerfile</option>
                <option :value="DEPLOY_BUILD_KIND.COMPOSE">Docker Compose</option>
                <option :value="DEPLOY_BUILD_KIND.K8S_MANIFEST">Kubernetes Manifest</option>
              </select>
            </div>
            <div v-if="!isK8sKind" class="field-group">
              <label :for="nodeIdField" class="field-label">Target Docker Host</label>
              <select :id="nodeIdField" v-model="nodeId" class="select" data-testid="deploy-app-node-select" :disabled="submitting">
                <option value="">Select host...</option>
                <option v-for="h in hosts" :key="h.id" :value="h.id">{{ h.hostname }} ({{ h.status }})</option>
              </select>
            </div>
            <div v-else class="field-group">
              <label :for="clusterIdField" class="field-label">Target Kubernetes Cluster</label>
              <select :id="clusterIdField" v-model="clusterId" class="select" data-testid="deploy-app-cluster-select" :disabled="submitting">
                <option value="">Select cluster...</option>
                <option v-for="c in k8sClusters" :key="c.id" :value="c.id">{{ c.name }}</option>
              </select>
            </div>
          </div>

          <div v-if="isK8sKind" class="form-grid-2">
            <div class="field-group">
              <label :for="nsId" class="field-label">Kubernetes Namespace</label>
              <input :id="nsId" v-model="k8sNamespace" type="text" class="input font-mono" placeholder="default" data-testid="deploy-app-ns-input" :disabled="submitting" />
            </div>
            <div class="field-group">
              <label :for="nodeIdField" class="field-label">Git Fetcher Host (Optional)</label>
              <select :id="nodeIdField" v-model="nodeId" class="select" :disabled="submitting">
                <option value="">Auto-select online host</option>
                <option v-for="h in hosts" :key="h.id" :value="h.id">{{ h.hostname }}</option>
              </select>
            </div>
          </div>

          <div class="form-grid-2">
            <div class="field-group">
              <label :for="repoId" class="field-label">Git Repository HTTPS URL</label>
              <input :id="repoId" v-model="repoUrl" type="url" class="input font-mono" placeholder="https://example.com/org/app.git" data-testid="deploy-app-repo-input" :disabled="submitting" />
            </div>
            <div class="field-group">
              <label :for="branchId" class="field-label">Branch</label>
              <input :id="branchId" v-model="branch" type="text" class="input font-mono" placeholder="main" data-testid="deploy-app-branch-input" :disabled="submitting" />
            </div>
          </div>

          <div class="form-grid-2">
            <div class="field-group">
              <label :for="gitUserId" class="field-label">Git Username (Optional)</label>
              <input :id="gitUserId" v-model="gitUsername" type="text" class="input" autocomplete="off" placeholder="x-access-token" :disabled="submitting || clearGitUsername" />
              <label v-if="isEditMode && app?.git_username" class="mini-check">
                <input v-model="clearGitUsername" type="checkbox" :disabled="submitting" />
                <span>Clear saved username</span>
              </label>
            </div>
            <div class="field-group">
              <label :for="tokenId" class="field-label">
                Deploy Token {{ isEditMode && app?.has_deploy_token ? '(Saved · Enter to Replace)' : '(Optional)' }}
              </label>
              <div class="input-secret-group">
                <input :id="tokenId" v-model="deployToken" :type="revealToken ? 'text' : 'password'" class="input font-mono" autocomplete="off" placeholder="Personal access or deploy token" data-testid="deploy-app-token-input" :disabled="submitting || clearDeployToken" />
                <button type="button" class="input-secret-btn" :aria-label="revealToken ? 'Hide deploy token' : 'Show deploy token'" :disabled="submitting || clearDeployToken" @click="revealToken = !revealToken">
                  <BaseIcon :name="revealToken ? 'eye-off' : 'eye'" :size="14" />
                </button>
              </div>
              <label v-if="isEditMode && app?.has_deploy_token" class="mini-check">
                <input v-model="clearDeployToken" type="checkbox" :disabled="submitting" />
                <span>Clear saved deploy token</span>
              </label>
            </div>
          </div>

          <div class="form-grid-2">
            <div class="field-group">
              <label :for="buildPathId" class="field-label">
                {{ isDockerfileKind ? 'Dockerfile Path' : isComposeKind ? 'Compose File Path' : 'Manifest YAML Path' }}
              </label>
              <input v-if="isDockerfileKind" :id="buildPathId" v-model="dockerfilePath" type="text" class="input font-mono" placeholder="Dockerfile" :disabled="submitting" />
              <input v-else-if="isComposeKind" :id="buildPathId" v-model="composePath" type="text" class="input font-mono" placeholder="docker-compose.yml" :disabled="submitting" />
              <input v-else :id="buildPathId" v-model="manifestPath" type="text" class="input font-mono" placeholder="deploy/app.yaml" :disabled="submitting" />
            </div>
            <div class="field-group">
              <label :for="ctxDirId" class="field-label">Build Context Directory</label>
              <input :id="ctxDirId" v-model="buildContextDir" type="text" class="input font-mono" placeholder="." :disabled="submitting" />
            </div>
          </div>

          <div class="form-grid-3">
            <div class="field-group">
              <label :for="targetPortId" class="field-label">Target Port</label>
              <input :id="targetPortId" v-model="targetPort" type="number" min="1" max="65535" class="input font-mono" placeholder="8080" data-testid="deploy-app-target-port-input" :disabled="submitting || clearPorts" />
              <label v-if="isEditMode && (app?.target_port || app?.host_port)" class="mini-check">
                <input v-model="clearPorts" type="checkbox" data-testid="deploy-app-clear-ports-checkbox" :disabled="submitting" /><span>Clear saved ports</span>
              </label>
            </div>
            <div class="field-group">
              <label :for="hostPortId" class="field-label">Host Port</label>
              <input :id="hostPortId" v-model="hostPort" type="number" min="1" max="65535" class="input font-mono" placeholder="8080" data-testid="deploy-app-host-port-input" :disabled="submitting || clearPorts" />
            </div>
            <div class="field-group">
              <label :for="domainId" class="field-label">Public Domain (Optional)</label>
              <input :id="domainId" v-model="publicDomain" type="text" class="input font-mono" placeholder="app.example.com" data-testid="deploy-app-domain-input" :disabled="submitting || clearPublicDomain" />
              <label v-if="isEditMode && app?.public_domain" class="mini-check">
                <input v-model="clearPublicDomain" type="checkbox" data-testid="deploy-app-clear-domain-checkbox" :disabled="submitting" /><span>Clear saved domain</span>
              </label>
            </div>
          </div>

          <div class="toggle-stack">
            <label class="switch-card">
              <div class="toggle-copy">
                <span class="toggle-title">Auto-Deploy on Webhook Push</span>
                <span class="toggle-sub">Accept HMAC-SHA256 / GitLab-Token push webhooks for the configured branch.</span>
              </div>
              <input v-model="autoDeploy" type="checkbox" class="ui-switch" :disabled="submitting" />
            </label>
            <label class="switch-card">
              <div class="toggle-copy">
                <span class="toggle-title">Require 4-Eyes Approval</span>
                <span class="toggle-sub">Gate manual deploys, webhook triggers, and config edits behind Step-Up + 4-Eyes.</span>
              </div>
              <input v-model="requireApproval" type="checkbox" class="ui-switch" :disabled="submitting" />
            </label>
            <label v-if="!isK8sKind" class="switch-card">
              <div class="toggle-copy">
                <span class="toggle-title">Allow Host Bind Mounts <span class="badge badge-amber">Admin-Only</span></span>
                <span class="toggle-sub">Permits host path mounts inside Docker Compose / container builds. Requires Workspace Admin.</span>
              </div>
              <input v-model="allowBindMounts" type="checkbox" class="ui-switch" data-testid="deploy-app-bind-mounts-checkbox" :disabled="submitting || !auth.isAdmin" />
            </label>
          </div>

          <FourEyesApprovalBar
            v-if="requiresGovernance && auth.isAdmin"
            v-model="approvalRequestId"
            :action-kind="ACTION_DEPLOY_APP_MUTATE"
            :target-id="approvalTargetId"
            :payload="approvalPayload"
            input-test-id="deploy-app-approval-input"
            mandatory
            :disabled="submitting"
          />

          <p v-if="validationError" class="validation-hint" role="status" data-testid="deploy-app-validation-hint">{{ validationError }}</p>

          <footer class="modal-foot">
            <button type="button" class="btn btn-secondary btn-sm" :disabled="submitting" @click="handleClose">Cancel</button>
            <button type="submit" class="btn btn-primary btn-sm" data-testid="deploy-app-save-btn" :disabled="submitting || Boolean(validationError)">
              <span v-if="submitting" class="spinner" aria-hidden="true" />
              <span>{{ isEditMode ? 'Save Changes' : 'Create Deploy App' }}</span>
            </button>
          </footer>
        </form>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.deploy-modal { width: min(680px, 95vw); display: flex; flex-direction: column; gap: 14px; }
.modal-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; }
.modal-title { margin: 0; font-size: var(--text-title-sm); font-weight: 600; color: var(--text-primary); }
.modal-sub { margin: 4px 0 0; font-size: var(--text-caption); color: var(--text-muted); }
.deploy-form { display: flex; flex-direction: column; gap: 12px; }
.form-grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.form-grid-3 { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; }
.toggle-stack { display: flex; flex-direction: column; gap: 8px; }
.toggle-copy { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.toggle-title { display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-body-sm); font-weight: 500; color: var(--text-primary); }
.toggle-sub { font-size: 11px; color: var(--text-muted); }
.mini-check { display: inline-flex; align-items: center; gap: 6px; font-size: 11px; color: var(--text-muted); margin-top: 2px; }
.validation-hint { margin: 0; font-size: var(--text-caption); color: var(--color-status-warning); }
.modal-foot { display: flex; justify-content: flex-end; gap: 8px; padding-top: 8px; border-top: 1px solid var(--color-border-subtle); }
@media (max-width: 767.98px) {
  .form-grid-2, .form-grid-3 { grid-template-columns: 1fr; }
}
</style>
