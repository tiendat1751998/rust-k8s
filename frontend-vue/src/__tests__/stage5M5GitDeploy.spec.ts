import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { nextTick } from 'vue';
import ui from '@nuxt/ui/vue-plugin';
import { createAppRouter } from '@/router';
import { formatApprovalActionLabel } from '@/api/approvals';
import { GOVERNANCE_MODE, SOLO_DIRECT_CONFIRMATION_TOKEN } from '@/api/governance';
import {
  ACTION_DEPLOY_APP_DELETE,
  ACTION_DEPLOY_APP_MUTATE,
  ACTION_DEPLOY_APP_ROLLBACK,
  ACTION_DEPLOY_APP_TRIGGER,
  DEPLOY_APP_STATUS,
  DEPLOY_BUILD_KIND,
  DEPLOY_RELEASE_STATUS,
  DEPLOY_TRIGGER_KIND,
  buildDeployAppCreateApprovalPayload,
  buildDeployAppDeleteApprovalPayload,
  buildDeployAppRotateWebhookApprovalPayload,
  buildDeployAppUpdateApprovalPayload,
  buildDeployEnvMutateApprovalPayload,
  buildDeployRollbackApprovalPayload,
  buildDeployTriggerApprovalPayload,
  createDeployApp,
  deleteDeployApp,
  rollbackDeployRelease,
  rotateDeployWebhookSecret,
  triggerDeployApp,
  type DeployAppDto,
  type DeployEnvVarDto,
  type DeployReleaseDto,
  type DeployReleaseLogDto,
} from '@/api/deployApps';
import type { ClusterSummaryDto, HostSummaryDto } from '@/api/hosts';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore, type AuthUserProfile } from '@/stores/authStore';
import GitDeployAppsPanel from '@/components/automation/GitDeployAppsPanel.vue';
import DeployAppModal from '@/components/automation/DeployAppModal.vue';
import DeployAppDetailDrawer from '@/components/automation/DeployAppDetailDrawer.vue';
import AutomationView from '@/views/AutomationView.vue';

const WS_ID = 'aaaa1111-2222-4333-8444-555555555501';
const WS_ID_B = 'aaaa1111-2222-4333-8444-555555555502';
const NODE_ID = 'bbbb1111-2222-4333-8444-555555555501';
const CLUSTER_ID = 'cccc1111-2222-4333-8444-555555555501';
const APP_ID = 'dddd1111-2222-4333-8444-555555555501';
const APP_ID_2 = 'dddd1111-2222-4333-8444-555555555502';
const REL_OK_ID = 'eeee1111-2222-4333-8444-555555555501';
const REL_FAIL_ID = 'eeee1111-2222-4333-8444-555555555502';
const REL_NEW_ID = 'eeee1111-2222-4333-8444-555555555503';
const APR_UUID = 'ffff1111-2222-4333-8444-555555555501';

const synthSecret = (tag: string): string => ['s5m5', 'synth', tag, '998877'].join('_');

const jsonRes = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });

function makeProfile(overrides: Partial<AuthUserProfile> = {}): AuthUserProfile {
  const role = overrides.role ?? 'admin';
  const governance_mode = overrides.governance_mode ?? GOVERNANCE_MODE.SOLO_DEVOPS;
  const require_mfa = overrides.require_mfa ?? false;
  return {
    id: 'u-m5-admin',
    email: 'ops@example.com',
    display_name: 'Deploy Admin',
    role,
    workspace_id: WS_ID,
    totp_enabled: overrides.totp_enabled ?? false,
    is_superadmin: false,
    governance_mode,
    active_admin_count: governance_mode === GOVERNANCE_MODE.SOLO_DEVOPS ? 1 : 2,
    require_mfa,
    workspaces: [
      {
        id: WS_ID,
        slug: 'prod',
        name: 'Prod Workspace',
        role,
        governance_mode,
        active_admin_count: governance_mode === GOVERNANCE_MODE.SOLO_DEVOPS ? 1 : 2,
        require_mfa,
      },
      {
        id: WS_ID_B,
        slug: 'staging',
        name: 'Staging Workspace',
        role,
        governance_mode,
        active_admin_count: 1,
        require_mfa: false,
      },
    ],
    ...overrides,
  };
}

function makeHost(overrides: Partial<HostSummaryDto> = {}): HostSummaryDto {
  return {
    id: NODE_ID,
    workspace_id: WS_ID,
    cluster_id: null,
    hostname: 'docker-prod-01',
    runtime_kind: 'docker',
    status: 'online',
    agent_version: '0.5.0',
    os_arch: 'linux/amd64',
    host_shell_enabled: false,
    last_heartbeat_at: '2026-12-10T10:00:00Z',
    checked_at: '2026-12-10T10:00:00Z',
    metadata: {},
    tunnel_connected: true,
    tunnel_rtt_ms: 12,
    dropped_logs_total: 0,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-10T10:00:00Z',
    ...overrides,
  };
}

function makeCluster(): ClusterSummaryDto {
  return {
    id: CLUSTER_ID,
    name: 'eks-prod-us',
    kind: 'kubernetes',
    status: 'healthy',
    api_endpoint: 'https://example.com/k8s',
    has_credentials: true,
    checked_at: '2026-12-10T10:00:00Z',
    last_error: null,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-10T10:00:00Z',
  };
}

function makeApp(overrides: Partial<DeployAppDto> = {}): DeployAppDto {
  return {
    id: APP_ID,
    workspace_id: WS_ID,
    name: 'Web API',
    slug: 'web-api',
    build_kind: DEPLOY_BUILD_KIND.DOCKERFILE,
    node_id: NODE_ID,
    cluster_id: null,
    k8s_namespace: null,
    repo_url: 'https://example.com/org/web-api.git',
    branch: 'main',
    git_username: null,
    dockerfile_path: 'Dockerfile',
    compose_path: null,
    manifest_path: null,
    build_context_dir: '.',
    target_port: 8080,
    host_port: 8080,
    public_domain: 'api.example.com',
    allow_bind_mounts: false,
    auto_deploy: true,
    require_approval: false,
    has_deploy_token: true,
    deploy_token_key_version: 1,
    webhook_secret_key_version: 1,
    webhook_url_path: `/api/v1/deploy/webhooks/${WS_ID}/${APP_ID}`,
    active_release_id: REL_OK_ID,
    last_status: DEPLOY_APP_STATUS.SUCCEEDED,
    last_commit_sha: 'abcdef1234567890abcdef1234567890abcdef12',
    last_deployed_at: '2026-12-10T09:00:00Z',
    last_webhook_at: null,
    created_by: 'u-m5-admin',
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-10T09:00:00Z',
    ...overrides,
  };
}

function makeRelease(overrides: Partial<DeployReleaseDto> = {}): DeployReleaseDto {
  return {
    id: REL_OK_ID,
    workspace_id: WS_ID,
    app_id: APP_ID,
    release_number: 2,
    trigger_kind: DEPLOY_TRIGGER_KIND.MANUAL,
    status: DEPLOY_RELEASE_STATUS.SUCCEEDED,
    branch: 'main',
    commit_sha: 'abcdef1234567890abcdef1234567890abcdef12',
    image_tag: 'k8sagents-app-web-api:abcdef12',
    rollback_from_release_id: null,
    has_log: true,
    log_truncated: false,
    error_message: null,
    duration_ms: 4210,
    triggered_by: 'u-m5-admin',
    started_at: '2026-12-10T09:00:00Z',
    finished_at: '2026-12-10T09:00:04Z',
    ...overrides,
  };
}

function makeEnvVar(overrides: Partial<DeployEnvVarDto> = {}): DeployEnvVarDto {
  return {
    id: 'env-1',
    app_id: APP_ID,
    env_key: 'DATABASE_URL',
    value: null,
    has_value: true,
    is_secret: true,
    is_build_arg: false,
    key_version: 1,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-10T09:00:00Z',
    ...overrides,
  };
}

describe('Stage 5 M5 Wave 5C — Pillar A: Coolify Git-to-Deploy CI/CD UI (3-Class Real-JSDOM Matrix)', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    const auth = useAuthStore();
    auth.setSession('jwt-m5-deploy', makeProfile());
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    document.body.innerHTML = '';
  });

  // =========================================================================
  // CLASS 1: Contracts, Canonical 4-Eyes Payloads & Happy Paths
  // =========================================================================

  it('C1.1 maps all 4 M5 deploy approval action labels and builds 1:1 backend canonical 4-Eyes payloads', () => {
    expect(formatApprovalActionLabel(ACTION_DEPLOY_APP_MUTATE)).toBe('Mutate Deploy App');
    expect(formatApprovalActionLabel(ACTION_DEPLOY_APP_DELETE)).toBe('Delete Deploy App');
    expect(formatApprovalActionLabel(ACTION_DEPLOY_APP_TRIGGER)).toBe('Trigger Deploy App');
    expect(formatApprovalActionLabel(ACTION_DEPLOY_APP_ROLLBACK)).toBe('Rollback Deploy App');

    const createPayload = buildDeployAppCreateApprovalPayload({
      slug: 'web-api',
      build_kind: DEPLOY_BUILD_KIND.DOCKERFILE,
      node_id: NODE_ID,
      repo_url: 'https://example.com/org/web-api.git',
      allow_bind_mounts: true,
      auto_deploy: true,
      require_approval: false,
      target_port: 8080,
      host_port: 8080,
    });
    expect(createPayload).toEqual({
      slug: 'web-api',
      build_kind: 'dockerfile',
      node_id: NODE_ID,
      cluster_id: null,
      k8s_namespace: null,
      repo_url: 'https://example.com/org/web-api.git',
      branch: 'main',
      dockerfile_path: 'Dockerfile',
      compose_path: null,
      manifest_path: null,
      build_context_dir: '.',
      allow_bind_mounts: true,
      auto_deploy: true,
      require_approval: false,
      target_port: 8080,
      host_port: 8080,
    });

    const updatePayload = buildDeployAppUpdateApprovalPayload(APP_ID, {
      slug: 'web-api',
      build_kind: DEPLOY_BUILD_KIND.K8S_MANIFEST,
      cluster_id: CLUSTER_ID,
      k8s_namespace: 'Kube-System',
      repo_url: 'https://example.com/org/k8s.git',
      branch: 'release',
      manifest_path: 'deploy/app.yaml',
      build_context_dir: '.',
      allow_bind_mounts: true,
      auto_deploy: false,
      require_approval: true,
    });
    expect(updatePayload).toEqual({
      app_id: APP_ID,
      slug: 'web-api',
      build_kind: 'k8s_manifest',
      node_id: null,
      cluster_id: CLUSTER_ID,
      k8s_namespace: 'kube-system',
      repo_url: 'https://example.com/org/k8s.git',
      branch: 'release',
      dockerfile_path: null,
      compose_path: null,
      manifest_path: 'deploy/app.yaml',
      build_context_dir: '.',
      allow_bind_mounts: false,
      auto_deploy: false,
      require_approval: true,
      target_port: null,
      host_port: null,
    });

    expect(buildDeployEnvMutateApprovalPayload(APP_ID, ['Z_KEY', 'A_KEY', 'A_KEY'], 'upsert')).toEqual({
      app_id: APP_ID,
      op: 'upsert',
      keys: ['A_KEY', 'Z_KEY'],
    });
    expect(buildDeployAppDeleteApprovalPayload(APP_ID)).toEqual({ app_id: APP_ID });
    expect(buildDeployAppRotateWebhookApprovalPayload(APP_ID)).toEqual({
      app_id: APP_ID,
      op: 'rotate_webhook_secret',
    });

    const app = makeApp();
    expect(
      buildDeployTriggerApprovalPayload(app, 'main', null, ['reg-b', 'reg-a']),
    ).toEqual({
      app_id: APP_ID,
      repo_url: app.repo_url,
      branch: 'main',
      commit_sha: null,
      build_kind: 'dockerfile',
      node_id: NODE_ID,
      cluster_id: null,
      k8s_namespace: null,
      dockerfile_path: 'Dockerfile',
      compose_path: null,
      manifest_path: null,
      build_context_dir: '.',
      allow_bind_mounts: false,
      target_port: 8080,
      host_port: 8080,
      registry_ids: ['reg-a', 'reg-b'],
      public_domain: 'api.example.com',
    });

    const rel = makeRelease();
    expect(buildDeployRollbackApprovalPayload(app, rel)).toEqual({
      app_id: APP_ID,
      release_id: REL_OK_ID,
      commit_sha: rel.commit_sha,
      image_tag: rel.image_tag,
      repo_url: app.repo_url,
      build_kind: 'dockerfile',
      node_id: NODE_ID,
      cluster_id: null,
      k8s_namespace: null,
      dockerfile_path: 'Dockerfile',
      compose_path: null,
      manifest_path: null,
      build_context_dir: '.',
      allow_bind_mounts: false,
      target_port: 8080,
      host_port: 8080,
      public_domain: 'api.example.com',
    });
  });

  it('C1.2 mounts ?tab=deploy Git Deploy Apps tab in AutomationView and creates an app with one-time webhook secret banner', async () => {
    const oneTimeSecret = synthSecret('whsec');
    const createdApp = makeApp({ webhook_secret: oneTimeSecret });
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes('/api/v1/automation/playbooks')) return jsonRes({ data: [], meta: { request_id: 'r1' } });
      if (url.includes('/api/v1/hosts')) return jsonRes({ data: [makeHost()], meta: { request_id: 'r2' } });
      if (url.includes('/api/v1/backups/policies')) return jsonRes({ data: [], meta: { request_id: 'r3' } });
      if (url.includes('/api/v1/audit')) return jsonRes({ data: [], meta: { request_id: 'r4' } });
      if (url.includes('/api/v1/clusters')) return jsonRes({ data: [makeCluster()], meta: { request_id: 'r5' } });
      if (url.includes('/api/v1/deploy/apps') && method === 'GET') {
        return jsonRes({ data: [makeApp()], meta: { request_id: 'r6' } });
      }
      if (url.includes('/api/v1/deploy/apps') && method === 'POST') {
        return jsonRes({ data: createdApp, meta: { request_id: 'r7' } }, 201);
      }
      return jsonRes({ data: [], meta: { request_id: 'r-def' } });
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/automation?tab=deploy');
    await router.isReady();

    const wrapper = mount(AutomationView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();

    expect(wrapper.text()).toContain('Git Deploy Apps');
    expect(wrapper.text()).toContain('Web API');
    expect(wrapper.text()).toContain('web-api');
    expect(wrapper.text()).toContain('abcdef12');
    expect(wrapper.find('[data-testid="new-deploy-app-btn"]').exists()).toBe(true);

    // Open Create Deploy App modal
    await wrapper.find('[data-testid="new-deploy-app-btn"]').trigger('click');
    await nextTick();
    await flushPromises();

    const nameInput = document.body.querySelector<HTMLInputElement>('[data-testid="deploy-app-name-input"]');
    const slugInput = document.body.querySelector<HTMLInputElement>('[data-testid="deploy-app-slug-input"]');
    const repoInput = document.body.querySelector<HTMLInputElement>('[data-testid="deploy-app-repo-input"]');
    expect(nameInput).toBeTruthy();
    expect(slugInput).toBeTruthy();
    expect(repoInput).toBeTruthy();

    nameInput!.value = 'Billing API';
    nameInput!.dispatchEvent(new Event('input'));
    await nextTick();
    expect(slugInput!.value).toBe('billing-api');

    repoInput!.value = 'https://example.com/org/billing-api.git';
    repoInput!.dispatchEvent(new Event('input'));
    await nextTick();

    const saveBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="deploy-app-save-btn"]');
    expect(saveBtn?.disabled).toBe(false);
    saveBtn!.click();
    await flushPromises();

    // One-time webhook secret banner appears with copy-ready full URL
    const banner = wrapper.find('[data-testid="webhook-secret-once-banner"]');
    expect(banner.exists()).toBe(true);
    expect(banner.text()).toContain(oneTimeSecret);
    expect(banner.text()).toContain(`/api/v1/deploy/webhooks/${WS_ID}/${APP_ID}`);

    // Dismiss wipes one-time secret cleanly
    await wrapper.find('[data-testid="dismiss-webhook-secret-btn"]').trigger('click');
    await nextTick();
    expect(wrapper.find('[data-testid="webhook-secret-once-banner"]').exists()).toBe(false);
    expect(wrapper.text()).not.toContain(oneTimeSecret);

    expect(fetchMock).toHaveBeenCalled();
    wrapper.unmount();
  });

  it('C1.3 DeployAppDetailDrawer polls queued release -> succeeded, renders build log, gates rollback to succeeded only, enforces env vault masking & mutual exclusion, and rotates webhook secret', async () => {
    vi.useFakeTimers();
    const rotatedSecret = synthSecret('rot_whsec');
    const envValDraft = synthSecret('env_secret');
    let releasePolls = 0;

    const app = makeApp();
    const initialReleases: DeployReleaseDto[] = [
      makeRelease({ id: REL_OK_ID, release_number: 2, status: DEPLOY_RELEASE_STATUS.SUCCEEDED }),
      makeRelease({ id: REL_FAIL_ID, release_number: 1, status: DEPLOY_RELEASE_STATUS.FAILED, image_tag: null, error_message: 'build failed' }),
    ];
    const queuedRelease = makeRelease({
      id: REL_NEW_ID,
      release_number: 3,
      status: DEPLOY_RELEASE_STATUS.QUEUED,
      duration_ms: null,
      finished_at: null,
    });
    const succeededNewRelease = makeRelease({
      id: REL_NEW_ID,
      release_number: 3,
      status: DEPLOY_RELEASE_STATUS.SUCCEEDED,
      duration_ms: 1900,
    });
    const logDto: DeployReleaseLogDto = {
      release_id: REL_NEW_ID,
      app_id: APP_ID,
      release_number: 3,
      status: DEPLOY_RELEASE_STATUS.SUCCEEDED,
      build_log: 'Step 1/3 : FROM scratch\nSuccessfully built k8sagents-app-web-api:abcdef12',
      log_truncated: false,
      error_message: null,
      duration_ms: 1900,
    };

    const existingEnvs: DeployEnvVarDto[] = [
      makeEnvVar({ env_key: 'DATABASE_URL', value: null, is_secret: true, is_build_arg: false }),
      makeEnvVar({ id: 'env-2', env_key: 'NODE_ENV', value: 'production', is_secret: false, is_build_arg: true }),
    ];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes(`/api/v1/deploy/apps/${APP_ID}/releases/${REL_NEW_ID}/log`)) {
        return jsonRes({ data: logDto, meta: { request_id: 'log-1' } });
      }
      if (url.includes(`/api/v1/deploy/apps/${APP_ID}/releases`) && method === 'GET') {
        releasePolls += 1;
        if (releasePolls === 1) {
          return jsonRes({ data: initialReleases, meta: { request_id: 'rel-1' } });
        }
        return jsonRes({ data: [succeededNewRelease, ...initialReleases], meta: { request_id: 'rel-2' } });
      }
      if (url.includes(`/api/v1/deploy/apps/${APP_ID}/deploy`) && method === 'POST') {
        return jsonRes({ data: queuedRelease, meta: { request_id: 'dep-1' } }, 202);
      }
      if (url.includes(`/api/v1/deploy/apps/${APP_ID}/env`) && method === 'GET') {
        return jsonRes({ data: existingEnvs, meta: { request_id: 'env-get' } });
      }
      if (url.includes(`/api/v1/deploy/apps/${APP_ID}/env`) && method === 'PUT') {
        return jsonRes({
          data: [
            ...existingEnvs,
            makeEnvVar({ id: 'env-3', env_key: 'API_SIGNING_KEY', value: null, is_secret: true, is_build_arg: false }),
          ],
          meta: { request_id: 'env-put' },
        });
      }
      if (url.includes(`/api/v1/deploy/apps/${APP_ID}/rotate-webhook-secret`) && method === 'POST') {
        return jsonRes({ data: makeApp({ webhook_secret: rotatedSecret }), meta: { request_id: 'rot-1' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'def' } });
    });

    const appStore = useAppStore();
    vi.spyOn(appStore, 'requestStepUp').mockResolvedValue(SOLO_DIRECT_CONFIRMATION_TOKEN);

    const wrapper = mount(DeployAppDetailDrawer, {
      props: {
        open: true,
        app,
        workspaceId: WS_ID,
        isAdmin: true,
        isOperatorOrHigher: true,
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // Rollback button enabled ONLY on succeeded release, disabled on failed release
    const okRollbackBtn = document.body.querySelector<HTMLButtonElement>(`[data-testid="rollback-release-${REL_OK_ID}"]`);
    const failRollbackBtn = document.body.querySelector<HTMLButtonElement>(`[data-testid="rollback-release-${REL_FAIL_ID}"]`);
    expect(okRollbackBtn?.disabled).toBe(false);
    expect(failRollbackBtn?.disabled).toBe(true);

    // Trigger Deploy Now -> polls every 2s until terminal succeeded & fetches log
    const deployBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="drawer-deploy-now-btn"]');
    expect(deployBtn).toBeTruthy();
    deployBtn!.click();
    await flushPromises();

    await vi.advanceTimersByTimeAsync(2100);
    await flushPromises();
    expect(releasePolls).toBeGreaterThanOrEqual(2);
    const logPane = document.body.querySelector('[data-testid="deploy-build-log-pane"]');
    expect(logPane?.textContent).toContain('Successfully built k8sagents-app-web-api:abcdef12');

    // Switch to Env Vault sub-tab: secret key masked, is_build_arg disabled when is_secret checked
    const envTabBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="deploy-subtab-env"]');
    envTabBtn!.click();
    await flushPromises();
    expect(document.body.textContent).toContain('DATABASE_URL');
    expect(document.body.textContent).toContain('Secret');
    expect(document.body.textContent).toContain('Build Arg');

    const secretChk = document.body.querySelector<HTMLInputElement>('[data-testid="env-is-secret-checkbox"]');
    const buildArgChk = document.body.querySelector<HTMLInputElement>('[data-testid="env-is-build-arg-checkbox"]');
    expect(secretChk?.checked).toBe(true);
    expect(buildArgChk?.disabled).toBe(true);

    const keyIn = document.body.querySelector<HTMLInputElement>('[data-testid="env-key-input"]');
    const valIn = document.body.querySelector<HTMLInputElement>('[data-testid="env-value-input"]');
    expect(valIn?.type).toBe('password');
    expect(valIn?.getAttribute('autocomplete')).toBe('off');
    keyIn!.value = 'API_SIGNING_KEY';
    keyIn!.dispatchEvent(new Event('input'));
    valIn!.value = envValDraft;
    valIn!.dispatchEvent(new Event('input'));
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="env-save-btn"]')!.click();
    await flushPromises();
    expect(document.body.textContent).toContain('API_SIGNING_KEY');

    // Switch to Webhook & Settings sub-tab & rotate secret
    document.body.querySelector<HTMLButtonElement>('[data-testid="deploy-subtab-webhook"]')!.click();
    await flushPromises();
    expect(document.body.textContent).toContain(`/api/v1/deploy/webhooks/${WS_ID}/${APP_ID}`);
    document.body.querySelector<HTMLButtonElement>('[data-testid="rotate-webhook-secret-btn"]')!.click();
    await flushPromises();
    expect(document.body.textContent).toContain(rotatedSecret);

    // Close wipes rotated secret
    await wrapper.setProps({ open: false });
    await nextTick();
    expect(document.body.textContent).not.toContain(rotatedSecret);
    wrapper.unmount();
  });

  // =========================================================================
  // CLASS 2: Adversarial / Failure / RBAC / Secret Wipe / Team 4-Eyes
  // =========================================================================

  it('C2.1 strictly omits X-Step-Up-Token in Solo DevOps (sanitizeStepUpToken) across deploy mutating endpoints', async () => {
    const seenHeaders: Headers[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (_input, init) => {
      seenHeaders.push(new Headers(init?.headers));
      return jsonRes({ data: makeApp(), meta: { request_id: 's1' } });
    });

    await createDeployApp(
      {
        name: 'A',
        slug: 'app-a',
        build_kind: DEPLOY_BUILD_KIND.DOCKERFILE,
        node_id: NODE_ID,
        repo_url: 'https://example.com/org/a.git',
        allow_bind_mounts: true,
      },
      SOLO_DIRECT_CONFIRMATION_TOKEN,
    );
    await deleteDeployApp(APP_ID, SOLO_DIRECT_CONFIRMATION_TOKEN);
    await rotateDeployWebhookSecret(APP_ID, SOLO_DIRECT_CONFIRMATION_TOKEN);
    await triggerDeployApp(APP_ID, {}, SOLO_DIRECT_CONFIRMATION_TOKEN);
    await rollbackDeployRelease(APP_ID, REL_OK_ID, SOLO_DIRECT_CONFIRMATION_TOKEN);

    expect(seenHeaders.length).toBe(5);
    for (const h of seenHeaders) {
      expect(h.get('X-Step-Up-Token')).toBeNull();
      expect(h.get('X-Workspace-Id')).toBe(WS_ID);
    }
  });

  it('C2.2 blocks non-Admin BEFORE requestStepUp on privileged deploy app create & preserves drafts on 409 error and wipes deployToken on close', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-op', makeProfile({ role: 'operator' }));
    const appStore = useAppStore();
    const stepUpSpy = vi.spyOn(appStore, 'requestStepUp').mockResolvedValue(SOLO_DIRECT_CONFIRMATION_TOKEN);
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      jsonRes(
        { error: { code: 'CONFLICT', message: 'slug already exists in workspace', request_id: 'c1' } },
        409,
      ),
    );

    const wrapper = mount(DeployAppModal, {
      props: { open: true, app: null, hosts: [makeHost()], clusters: [makeCluster()] },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    const nameIn = document.body.querySelector<HTMLInputElement>('[data-testid="deploy-app-name-input"]')!;
    const repoIn = document.body.querySelector<HTMLInputElement>('[data-testid="deploy-app-repo-input"]')!;
    const tokIn = document.body.querySelector<HTMLInputElement>('[data-testid="deploy-app-token-input"]')!;
    const bindChk = document.body.querySelector<HTMLInputElement>('[data-testid="deploy-app-bind-mounts-checkbox"]')!;

    const draftSecret = synthSecret('git_tok');
    nameIn.value = 'Edge App';
    nameIn.dispatchEvent(new Event('input'));
    repoIn.value = 'https://example.com/org/edge.git';
    repoIn.dispatchEvent(new Event('input'));
    tokIn.value = draftSecret;
    tokIn.dispatchEvent(new Event('input'));
    expect(tokIn.type).toBe('password');
    expect(tokIn.getAttribute('autocomplete')).toBe('off');
    expect(bindChk.disabled).toBe(true); // Admin-only control disabled for Operator!
    await nextTick();

    // Submit unprivileged app -> backend 409 preserves user draft
    document.body.querySelector<HTMLButtonElement>('[data-testid="deploy-app-save-btn"]')!.click();
    await flushPromises();
    expect(stepUpSpy).not.toHaveBeenCalled();
    expect(document.body.textContent).toContain('slug already exists in workspace');
    expect(nameIn.value).toBe('Edge App');
    expect(tokIn.value).toBe(draftSecret);

    // Close modal wipes deployToken draft
    await wrapper.setProps({ open: false });
    await nextTick();
    await wrapper.setProps({ open: true });
    await nextTick();
    const reopenedTok = document.body.querySelector<HTMLInputElement>('[data-testid="deploy-app-token-input"]')!;
    expect(reopenedTok.value).toBe('');
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    wrapper.unmount();
  });

  it('C2.3 renders Team 4-Eyes FourEyesApprovalBar on privileged app creation and forwards X-Approval-Request-Id', async () => {
    const auth = useAuthStore();
    auth.setSession(
      'jwt-team-admin',
      makeProfile({ role: 'admin', governance_mode: GOVERNANCE_MODE.TEAM_FOUR_EYES }),
    );
    const appStore = useAppStore();
    vi.spyOn(appStore, 'requestStepUp').mockResolvedValue('real-totp-stepup-tok');

    let capturedApprovalHeader: string | null = null;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes('/api/v1/approvals')) {
        return jsonRes({ data: [], meta: { request_id: 'ap-1' } });
      }
      if (url.includes('/api/v1/deploy/apps') && method === 'POST') {
        capturedApprovalHeader = new Headers(init?.headers).get('X-Approval-Request-Id');
        return jsonRes({ data: makeApp({ allow_bind_mounts: true }), meta: { request_id: 'cr-1' } }, 201);
      }
      return jsonRes({ data: [], meta: { request_id: 'd1' } });
    });

    const wrapper = mount(DeployAppModal, {
      props: { open: true, app: null, hosts: [makeHost()], clusters: [makeCluster()] },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    const nameIn = document.body.querySelector<HTMLInputElement>('[data-testid="deploy-app-name-input"]')!;
    const repoIn = document.body.querySelector<HTMLInputElement>('[data-testid="deploy-app-repo-input"]')!;
    const bindChk = document.body.querySelector<HTMLInputElement>('[data-testid="deploy-app-bind-mounts-checkbox"]')!;

    nameIn.value = 'Privileged App';
    nameIn.dispatchEvent(new Event('input'));
    repoIn.value = 'https://example.com/org/priv.git';
    repoIn.dispatchEvent(new Event('input'));
    bindChk.checked = true;
    bindChk.dispatchEvent(new Event('change'));
    await flushPromises();

    expect(document.body.querySelector('[data-testid="four-eyes-approval-bar"]')).toBeTruthy();
    const aprIn = document.body.querySelector<HTMLInputElement>('[data-testid="deploy-app-approval-input"]')!;
    aprIn.value = APR_UUID;
    aprIn.dispatchEvent(new Event('input'));
    await nextTick();

    document.body.querySelector<HTMLButtonElement>('[data-testid="deploy-app-save-btn"]')!.click();
    await flushPromises();

    expect(capturedApprovalHeader).toBe(APR_UUID);
    wrapper.unmount();
  });

  // =========================================================================
  // CLASS 3: Concurrency / Double-Submit Lock & Stale Poll/Fetch Cancellation
  // =========================================================================

  it('C3.1 enforces double-submit lock on Deploy Now and aborts stale out-of-order release fetches on app/drawer switch', async () => {
    let deployCalls = 0;
    const deployResolver: { fn: ((r: Response) => void) | null } = { fn: null };
    const app1ReleasesResolver: { fn: ((r: Response) => void) | null } = { fn: null };

    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes(`/api/v1/deploy/apps/${APP_ID}/deploy`) && method === 'POST') {
        deployCalls += 1;
        return new Promise<Response>((resolve) => {
          deployResolver.fn = resolve;
        });
      }
      if (url.includes(`/api/v1/deploy/apps/${APP_ID}/releases`)) {
        return new Promise<Response>((resolve) => {
          app1ReleasesResolver.fn = resolve;
        });
      }
      if (url.includes(`/api/v1/deploy/apps/${APP_ID_2}/releases`)) {
        return Promise.resolve(
          jsonRes({
            data: [makeRelease({ id: 'rel-app2', app_id: APP_ID_2, release_number: 9 })],
            meta: { request_id: 'a2-rel' },
          }),
        );
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'def' } }));
    });

    const wrapper = mount(DeployAppDetailDrawer, {
      props: {
        open: true,
        app: makeApp({ id: APP_ID }),
        workspaceId: WS_ID,
        isAdmin: true,
        isOperatorOrHigher: true,
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();

    // Double-click Deploy Now while first request is still pending
    const deployBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="drawer-deploy-now-btn"]')!;
    deployBtn.click();
    deployBtn.click();
    await nextTick();
    expect(deployCalls).toBe(1);

    // Switch app to APP_ID_2 BEFORE APP_ID's slow release response resolves
    await wrapper.setProps({ app: makeApp({ id: APP_ID_2, name: 'Second App', slug: 'second-app' }) });
    await flushPromises();
    expect(document.body.textContent).toContain('#9');

    // Now resolve stale APP_ID responses -> must be ignored by epoch guard
    app1ReleasesResolver.fn?.(
      jsonRes({
        data: [makeRelease({ id: 'rel-stale', app_id: APP_ID, release_number: 777 })],
        meta: { request_id: 'stale' },
      }),
    );
    deployResolver.fn?.(jsonRes({ data: makeRelease({ id: 'rel-stale-dep', release_number: 888 }), meta: { request_id: 'sd' } }, 202));
    await flushPromises();
    expect(document.body.textContent).not.toContain('#777');
    expect(document.body.textContent).not.toContain('#888');
    expect(document.body.textContent).toContain('#9');

    wrapper.unmount();
  });

  it('C3.2 aborts stale workspace apps list fetch on workspace switch in GitDeployAppsPanel', async () => {
    const wsAResolver: { fn: ((r: Response) => void) | null } = { fn: null };
    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const ws = new Headers(init?.headers).get('X-Workspace-Id');
      if (url.includes('/api/v1/deploy/apps')) {
        if (ws === WS_ID) {
          return new Promise<Response>((resolve) => {
            wsAResolver.fn = resolve;
          });
        }
        return Promise.resolve(
          jsonRes({
            data: [makeApp({ id: APP_ID_2, workspace_id: WS_ID_B, name: 'Staging App', slug: 'staging-app' })],
            meta: { request_id: 'wsb' },
          }),
        );
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'def' } }));
    });

    const auth = useAuthStore();
    const wrapper = mount(GitDeployAppsPanel, {
      props: { hosts: [makeHost()], isAdmin: true, isOperatorOrHigher: true, workspaceId: WS_ID },
      global: { plugins: [ui] },
    });
    await nextTick();

    auth.setWorkspaceId(WS_ID_B);
    await wrapper.setProps({ workspaceId: WS_ID_B });
    await flushPromises();
    expect(wrapper.text()).toContain('Staging App');

    wsAResolver.fn?.(
      jsonRes({
        data: [makeApp({ id: APP_ID, workspace_id: WS_ID, name: 'Stale Prod App', slug: 'stale-prod' })],
        meta: { request_id: 'wsa' },
      }),
    );
    await flushPromises();
    expect(wrapper.text()).not.toContain('Stale Prod App');
    expect(wrapper.text()).toContain('Staging App');
    wrapper.unmount();
  });

  it('C2.4 Team 4-Eyes DELETE /env/{key} builds op=delete approval card, blocks TOTP burn before UUID entry, and forwards X-Approval-Request-Id', async () => {
    const auth = useAuthStore();
    auth.setSession(
      'jwt-team-env',
      makeProfile({ role: 'admin', governance_mode: GOVERNANCE_MODE.TEAM_FOUR_EYES }),
    );
    const appStore = useAppStore();
    const stepUpSpy = vi.spyOn(appStore, 'requestStepUp').mockResolvedValue('real-totp-env-del');

    const captured: { deleteHeader: string | null; approvalPayload: Record<string, unknown> | null } = {
      deleteHeader: null,
      approvalPayload: null,
    };
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes('/api/v1/approvals') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}')) as { payload?: Record<string, unknown> };
        captured.approvalPayload = body.payload ?? null;
        return jsonRes({ data: { id: APR_UUID, status: 'pending', action_kind: ACTION_DEPLOY_APP_MUTATE, target_id: APP_ID }, meta: { request_id: 'ap' } }, 201);
      }
      if (url.includes('/api/v1/approvals')) return jsonRes({ data: [], meta: { request_id: 'apl' } });
      if (url.includes(`/api/v1/deploy/apps/${APP_ID}/releases`)) return jsonRes({ data: [], meta: { request_id: 'r' } });
      if (url.includes(`/api/v1/deploy/apps/${APP_ID}/env/DATABASE_URL`) && method === 'DELETE') {
        captured.deleteHeader = new Headers(init?.headers).get('X-Approval-Request-Id');
        return jsonRes({ data: { deleted: true, app_id: APP_ID, env_key: 'DATABASE_URL' }, meta: { request_id: 'del' } });
      }
      if (url.includes(`/api/v1/deploy/apps/${APP_ID}/env`)) {
        return jsonRes({ data: [makeEnvVar({ env_key: 'DATABASE_URL' })], meta: { request_id: 'eg' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'd' } });
    });

    const wrapper = mount(DeployAppDetailDrawer, {
      props: {
        open: true,
        app: makeApp({ require_approval: true }),
        workspaceId: WS_ID,
        isAdmin: true,
        isOperatorOrHigher: true,
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    document.body.querySelector<HTMLButtonElement>('[data-testid="deploy-subtab-env"]')!.click();
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="delete-env-DATABASE_URL"]')!.click();
    await flushPromises();

    // Must NOT burn TOTP before approval UUID is supplied; renders op="delete" 4-Eyes bar!
    expect(stepUpSpy).not.toHaveBeenCalled();
    const delAprInput = document.body.querySelector<HTMLInputElement>('[data-testid="env-delete-approval-input"]');
    expect(delAprInput).toBeTruthy();

    // Click Request 4-Eyes Approval inside delete card -> payload must have op === 'delete'
    const delCard = document.body.querySelector<HTMLElement>('[data-testid="env-delete-confirm-card"]')!;
    delCard.querySelector<HTMLButtonElement>('[data-testid="four-eyes-request-btn"]')!.click();
    await flushPromises();
    expect(captured.approvalPayload).toEqual({ app_id: APP_ID, op: 'delete', keys: ['DATABASE_URL'] });

    delAprInput!.value = APR_UUID;
    delAprInput!.dispatchEvent(new Event('input'));
    await nextTick();

    document.body.querySelector<HTMLButtonElement>('[data-testid="confirm-delete-env-btn"]')!.click();
    await flushPromises();
    expect(stepUpSpy).toHaveBeenCalledTimes(1);
    expect(captured.deleteHeader).toBe(APR_UUID);
    wrapper.unmount();
  });

  it('C2.5 strips one-time webhook_secret from stored apps/detailApp and emitted updated DTO', async () => {
    const oneTimeSecret = synthSecret('strip_whsec');
    const rotatedSecret = synthSecret('strip_rotsec');
    const appStore = useAppStore();
    vi.spyOn(appStore, 'requestStepUp').mockResolvedValue(SOLO_DIRECT_CONFIRMATION_TOKEN);

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes('/rotate-webhook-secret') && method === 'POST') {
        return jsonRes({ data: makeApp({ webhook_secret: rotatedSecret }), meta: { request_id: 'rot' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'd' } });
    });

    const drawer = mount(DeployAppDetailDrawer, {
      props: { open: true, app: makeApp(), workspaceId: WS_ID, isAdmin: true, isOperatorOrHigher: true },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    document.body.querySelector<HTMLButtonElement>('[data-testid="deploy-subtab-webhook"]')!.click();
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="rotate-webhook-secret-btn"]')!.click();
    await flushPromises();

    const updatedEvents = drawer.emitted('updated');
    expect(updatedEvents?.[0]?.[0]).toBeTruthy();
    expect((updatedEvents![0][0] as DeployAppDto).webhook_secret).toBeUndefined();
    drawer.unmount();

    // Panel create: webhook_secret shown only in one-time banner and stripped from apps array
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes('/api/v1/deploy/apps') && method === 'POST') {
        return jsonRes({ data: makeApp({ webhook_secret: oneTimeSecret }), meta: { request_id: 'c1' } }, 201);
      }
      return jsonRes({ data: [], meta: { request_id: 'l1' } });
    });

    const panel = mount(GitDeployAppsPanel, {
      props: { hosts: [makeHost()], isAdmin: true, isOperatorOrHigher: true, workspaceId: WS_ID },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    await panel.find('[data-testid="new-deploy-app-btn"]').trigger('click');
    await nextTick();
    const nIn = document.body.querySelector<HTMLInputElement>('[data-testid="deploy-app-name-input"]')!;
    const rIn = document.body.querySelector<HTMLInputElement>('[data-testid="deploy-app-repo-input"]')!;
    nIn.value = 'Secret Check';
    nIn.dispatchEvent(new Event('input'));
    rIn.value = 'https://example.com/org/sec.git';
    rIn.dispatchEvent(new Event('input'));
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="deploy-app-save-btn"]')!.click();
    await flushPromises();

    expect(panel.text()).toContain(oneTimeSecret);
    await panel.find('[data-testid="dismiss-webhook-secret-btn"]').trigger('click');
    await nextTick();
    // Open drawer for the saved app — app prop passed to drawer must NOT contain webhook_secret!
    await panel.find(`[data-testid="inspect-deploy-app-${APP_ID}"]`).trigger('click');
    await nextTick();
    const drawerPropApp = panel.findComponent(DeployAppDetailDrawer).props('app') as DeployAppDto | null;
    expect(drawerPropApp?.webhook_secret).toBeUndefined();
    panel.unmount();
  });

  it('C2.6 Edit-mode DeployAppModal preserves existing ports in 4-Eyes payload unless clearPorts checked, and wires clearPorts + clearPublicDomain', async () => {
    const auth = useAuthStore();
    auth.setSession(
      'jwt-team-edit',
      makeProfile({ role: 'admin', governance_mode: GOVERNANCE_MODE.TEAM_FOUR_EYES }),
    );
    const appStore = useAppStore();
    vi.spyOn(appStore, 'requestStepUp').mockResolvedValue('real-totp-edit');

    const captured: { approvalPayload: Record<string, unknown> | null; putBody: Record<string, unknown> | null } = {
      approvalPayload: null,
      putBody: null,
    };
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes('/api/v1/approvals') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}')) as { payload?: Record<string, unknown> };
        captured.approvalPayload = body.payload ?? null;
        return jsonRes({ data: { id: APR_UUID, status: 'pending', action_kind: ACTION_DEPLOY_APP_MUTATE, target_id: APP_ID }, meta: { request_id: 'ap' } }, 201);
      }
      if (url.includes('/api/v1/approvals')) return jsonRes({ data: [], meta: { request_id: 'al' } });
      if (url.includes(`/api/v1/deploy/apps/${APP_ID}`) && method === 'PUT') {
        captured.putBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        return jsonRes({ data: makeApp({ target_port: null, host_port: null, public_domain: null }), meta: { request_id: 'pu' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'd' } });
    });

    const modal = mount(DeployAppModal, {
      props: {
        open: true,
        app: makeApp({ require_approval: true, target_port: 8080, host_port: 8080, public_domain: 'api.example.com' }),
        hosts: [makeHost()],
        clusters: [makeCluster()],
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // Clear text in target_port input WITHOUT checking clearPorts -> backend falls back to existing 8080!
    const tPortIn = document.body.querySelector<HTMLInputElement>('[data-testid="deploy-app-target-port-input"]')!;
    const hPortIn = document.body.querySelector<HTMLInputElement>('[data-testid="deploy-app-host-port-input"]')!;
    tPortIn.value = '';
    tPortIn.dispatchEvent(new Event('input'));
    hPortIn.value = '';
    hPortIn.dispatchEvent(new Event('input'));
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="four-eyes-request-btn"]')!.click();
    await flushPromises();
    expect(captured.approvalPayload?.target_port).toBe(8080);
    expect(captured.approvalPayload?.host_port).toBe(8080);

    // Check clearPorts + clearPublicDomain -> payload sets ports to null and PUT sends clear_ports & clear_public_domain
    const clearPortsChk = document.body.querySelector<HTMLInputElement>('[data-testid="deploy-app-clear-ports-checkbox"]')!;
    const clearDomainChk = document.body.querySelector<HTMLInputElement>('[data-testid="deploy-app-clear-domain-checkbox"]')!;
    clearPortsChk.checked = true;
    clearPortsChk.dispatchEvent(new Event('change'));
    clearDomainChk.checked = true;
    clearDomainChk.dispatchEvent(new Event('change'));
    await flushPromises();
    document.body.querySelector<HTMLButtonElement>('[data-testid="four-eyes-request-btn"]')!.click();
    await flushPromises();
    expect(captured.approvalPayload?.target_port).toBeNull();
    expect(captured.approvalPayload?.host_port).toBeNull();

    const aprIn = document.body.querySelector<HTMLInputElement>('[data-testid="deploy-app-approval-input"]')!;
    aprIn.value = APR_UUID;
    aprIn.dispatchEvent(new Event('input'));
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="deploy-app-save-btn"]')!.click();
    await flushPromises();
    expect(captured.putBody?.clear_ports).toBe(true);
    expect(captured.putBody?.clear_public_domain).toBe(true);
    modal.unmount();
  });

  it('C3.3 resets deploying flag when switching app mid-flight and clears stale rollback/delete approval UUID across target switches', async () => {
    const auth = useAuthStore();
    auth.setSession(
      'jwt-team-race',
      makeProfile({ role: 'admin', governance_mode: GOVERNANCE_MODE.TEAM_FOUR_EYES }),
    );
    const relA = makeRelease({ id: REL_OK_ID, release_number: 2 });
    const relB = makeRelease({ id: REL_NEW_ID, release_number: 3 });

    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes(`/api/v1/deploy/apps/${APP_ID}/deploy`) && method === 'POST') {
        return new Promise<Response>(() => {}); // never settles before switch
      }
      if (url.includes(`/api/v1/deploy/apps/${APP_ID}/releases`)) {
        return Promise.resolve(jsonRes({ data: [relB, relA], meta: { request_id: 'r1' } }));
      }
      if (url.includes(`/api/v1/deploy/apps/${APP_ID_2}/releases`)) {
        return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r2' } }));
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'd' } }));
    });

    const drawer = mount(DeployAppDetailDrawer, {
      props: { open: true, app: makeApp({ id: APP_ID }), workspaceId: WS_ID, isAdmin: true, isOperatorOrHigher: true },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // Start Deploy Now (in-flight) -> switch app -> Deploy Now button on APP_ID_2 MUST be unlocked!
    document.body.querySelector<HTMLButtonElement>('[data-testid="drawer-deploy-now-btn"]')!.click();
    await nextTick();
    expect(document.body.querySelector<HTMLButtonElement>('[data-testid="drawer-deploy-now-btn"]')?.disabled).toBe(true);

    await drawer.setProps({ app: makeApp({ id: APP_ID_2, slug: 'app-two' }) });
    await flushPromises();
    expect(document.body.querySelector<HTMLButtonElement>('[data-testid="drawer-deploy-now-btn"]')?.disabled).toBe(false);

    // Switch back to APP_ID: click Rollback on relA -> enter APR_UUID -> click Rollback on relB -> stale UUID must be cleared!
    await drawer.setProps({ app: makeApp({ id: APP_ID }) });
    await flushPromises();
    document.body.querySelector<HTMLButtonElement>(`[data-testid="rollback-release-${relA.id}"]`)!.click();
    await flushPromises();
    const rbIn = document.body.querySelector<HTMLInputElement>('[data-testid="deploy-rollback-approval-input"]')!;
    rbIn.value = APR_UUID;
    rbIn.dispatchEvent(new Event('input'));
    await nextTick();
    expect(rbIn.value).toBe(APR_UUID);

    document.body.querySelector<HTMLButtonElement>(`[data-testid="rollback-release-${relB.id}"]`)!.click();
    await flushPromises();
    expect(document.body.querySelector<HTMLInputElement>('[data-testid="deploy-rollback-approval-input"]')!.value).toBe('');
    drawer.unmount();
  });

  it('C1.4 handles Vue numeric v-model coercion on Target Port / Host Port <input type="number"> without throwing and serializes integer ports cleanly', async () => {
    const captured: { postBody: Record<string, unknown> | null; vueErrors: unknown[] } = {
      postBody: null,
      vueErrors: [],
    };
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes('/api/v1/deploy/apps') && method === 'POST') {
        captured.postBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        return jsonRes({ data: makeApp({ target_port: 80, host_port: 8088 }), meta: { request_id: 'np-1' } }, 201);
      }
      return jsonRes({ data: [], meta: { request_id: 'np-def' } });
    });

    const modal = mount(DeployAppModal, {
      props: { open: true, app: null, hosts: [makeHost()], clusters: [makeCluster()] },
      global: {
        plugins: [ui],
        config: {
          errorHandler: (err: unknown) => {
            captured.vueErrors.push(err);
          },
        },
      },
      attachTo: document.body,
    });
    await flushPromises();

    const nameIn = document.body.querySelector<HTMLInputElement>('[data-testid="deploy-app-name-input"]')!;
    const repoIn = document.body.querySelector<HTMLInputElement>('[data-testid="deploy-app-repo-input"]')!;
    const tPortIn = document.body.querySelector<HTMLInputElement>('[data-testid="deploy-app-target-port-input"]')!;
    const hPortIn = document.body.querySelector<HTMLInputElement>('[data-testid="deploy-app-host-port-input"]')!;

    nameIn.value = 'Nginx Edge';
    nameIn.dispatchEvent(new Event('input'));
    repoIn.value = 'https://example.com/org/nginx-edge.git';
    repoIn.dispatchEvent(new Event('input'));
    await nextTick();

    // Typing numeric values into <input type="number"> causes Vue v-model to assign JS numbers (80, 8088)
    tPortIn.value = '80';
    tPortIn.dispatchEvent(new Event('input'));
    hPortIn.value = '8088';
    hPortIn.dispatchEvent(new Event('input'));
    await nextTick();

    expect(captured.vueErrors).toEqual([]);
    expect(document.body.querySelector('[data-testid="deploy-app-validation-hint"]')).toBeNull();
    const saveBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="deploy-app-save-btn"]')!;
    expect(saveBtn.disabled).toBe(false);

    // Out-of-range numeric port (0 and 70000) and host port without target port must validate cleanly without crashing
    tPortIn.value = '0';
    tPortIn.dispatchEvent(new Event('input'));
    await nextTick();
    expect(captured.vueErrors).toEqual([]);
    expect(document.body.querySelector('[data-testid="deploy-app-validation-hint"]')?.textContent).toContain('Target port must be between 1 and 65535.');

    tPortIn.value = '70000';
    tPortIn.dispatchEvent(new Event('input'));
    await nextTick();
    expect(captured.vueErrors).toEqual([]);
    expect(document.body.querySelector('[data-testid="deploy-app-validation-hint"]')?.textContent).toContain('Target port must be between 1 and 65535.');

    tPortIn.value = '';
    tPortIn.dispatchEvent(new Event('input'));
    await nextTick();
    expect(captured.vueErrors).toEqual([]);
    expect(document.body.querySelector('[data-testid="deploy-app-validation-hint"]')?.textContent).toContain('Host port requires a target port.');

    // Restore valid numeric ports 80 / 8088 and submit
    tPortIn.value = '80';
    tPortIn.dispatchEvent(new Event('input'));
    hPortIn.value = '8088';
    hPortIn.dispatchEvent(new Event('input'));
    await nextTick();
    expect(captured.vueErrors).toEqual([]);
    expect(saveBtn.disabled).toBe(false);

    saveBtn.click();
    await flushPromises();
    expect(captured.postBody?.target_port).toBe(80);
    expect(captured.postBody?.host_port).toBe(8088);
    expect(modal.emitted('saved')?.[0]?.[0]).toBeTruthy();
    modal.unmount();
  });

  it('C1.5 syncs DeployAppDetailDrawer and GitDeployAppsPanel status + commit via getDeployApp when release polling transitions queued -> succeeded (stripping webhook_secret)', async () => {
    vi.useFakeTimers();
    const leakedSecret = synthSecret('poll_strip');
    const finalCommit = '99887766aabbccddeeff00112233445566778899';
    let releasePhase: typeof DEPLOY_APP_STATUS.IDLE | typeof DEPLOY_APP_STATUS.QUEUED | typeof DEPLOY_APP_STATUS.SUCCEEDED =
      DEPLOY_APP_STATUS.IDLE;
    let getAppCalls = 0;
    let releaseListCalls = 0;

    const idleApp = makeApp({
      last_status: DEPLOY_APP_STATUS.IDLE,
      last_commit_sha: null,
      last_deployed_at: null,
      active_release_id: null,
    });
    const succeededApp = makeApp({
      last_status: DEPLOY_APP_STATUS.SUCCEEDED,
      last_commit_sha: finalCommit,
      last_deployed_at: '2026-12-10T14:05:00Z',
      active_release_id: REL_NEW_ID,
      updated_at: '2026-12-10T14:05:00Z',
      webhook_secret: leakedSecret,
    });
    const queuedRelease = makeRelease({
      id: REL_NEW_ID,
      release_number: 1,
      status: DEPLOY_RELEASE_STATUS.QUEUED,
      commit_sha: null,
      duration_ms: null,
      finished_at: null,
    });
    const succeededRelease = makeRelease({
      id: REL_NEW_ID,
      release_number: 1,
      status: DEPLOY_RELEASE_STATUS.SUCCEEDED,
      commit_sha: finalCommit,
      duration_ms: 1450,
    });

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes('/api/v1/clusters')) return jsonRes({ data: [makeCluster()], meta: { request_id: 'cl' } });
      if (url.includes(`/api/v1/deploy/apps/${APP_ID}/deploy`) && method === 'POST') {
        releasePhase = DEPLOY_APP_STATUS.QUEUED;
        return jsonRes({ data: queuedRelease, meta: { request_id: 'dep' } }, 202);
      }
      if (url.includes(`/api/v1/deploy/apps/${APP_ID}/releases/${REL_NEW_ID}/log`)) {
        return jsonRes({
          data: {
            release_id: REL_NEW_ID,
            app_id: APP_ID,
            release_number: 1,
            status: DEPLOY_RELEASE_STATUS.SUCCEEDED,
            build_log: 'Deployed cleanly',
            log_truncated: false,
            error_message: null,
            duration_ms: 1450,
          },
          meta: { request_id: 'lg' },
        });
      }
      if (url.includes(`/api/v1/deploy/apps/${APP_ID}/releases`) && method === 'GET') {
        releaseListCalls += 1;
        if (releasePhase === DEPLOY_APP_STATUS.QUEUED) {
          releasePhase = DEPLOY_APP_STATUS.SUCCEEDED;
          return jsonRes({ data: [succeededRelease], meta: { request_id: 'rel-ok' } });
        }
        return jsonRes({ data: [], meta: { request_id: 'rel-init' } });
      }
      if (url.includes(`/api/v1/deploy/apps/${APP_ID}/env`)) {
        return jsonRes({ data: [], meta: { request_id: 'env' } });
      }
      if (url.endsWith(`/api/v1/deploy/apps/${APP_ID}`) && method === 'GET') {
        getAppCalls += 1;
        return jsonRes({
          data: releasePhase === DEPLOY_APP_STATUS.SUCCEEDED ? succeededApp : idleApp,
          meta: { request_id: 'app-get' },
        });
      }
      if (url.includes('/api/v1/deploy/apps') && method === 'GET') {
        return jsonRes({ data: [idleApp], meta: { request_id: 'list' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'def' } });
    });

    const panel = mount(GitDeployAppsPanel, {
      props: { hosts: [makeHost()], isAdmin: true, isOperatorOrHigher: true, workspaceId: WS_ID },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    expect(panel.text()).toContain('Idle');

    // Open detail drawer and trigger Deploy Now
    await panel.find(`[data-testid="inspect-deploy-app-${APP_ID}"]`).trigger('click');
    await flushPromises();
    document.body.querySelector<HTMLButtonElement>('[data-testid="drawer-deploy-now-btn"]')!.click();
    await flushPromises();

    const callsBeforePoll = getAppCalls;
    const releaseCallsBeforePoll = releaseListCalls;
    await vi.advanceTimersByTimeAsync(2100);
    await flushPromises();

    // Terminal poll transition MUST fetch getDeployApp exactly once, emit sanitized updated DTO,
    // keep drawer releases & build log intact (no watcher reset / redundant loadDrawerData), and update both drawer + panel table!
    expect(getAppCalls).toBe(callsBeforePoll + 1);
    expect(releaseListCalls).toBe(releaseCallsBeforePoll + 1);
    const drawerCmp = panel.findComponent(DeployAppDetailDrawer);
    const emittedUpdates = drawerCmp.emitted('updated') ?? [];
    expect(emittedUpdates.length).toBe(1);
    const latestEmitted = emittedUpdates[emittedUpdates.length - 1][0] as DeployAppDto;
    expect(latestEmitted.last_status).toBe(DEPLOY_APP_STATUS.SUCCEEDED);
    expect(latestEmitted.last_commit_sha).toBe(finalCommit);
    expect(latestEmitted.webhook_secret).toBeUndefined();

    // Release #1 & build log remain rendered inside drawer (no destructive reset on parent props.app refresh)
    expect(document.body.textContent).toContain('#1');
    expect(document.body.querySelector('[data-testid="deploy-build-log-pane"]')?.textContent).toContain('Deployed cleanly');

    // Both drawer header badge and GitDeployAppsPanel table row reflect Succeeded + 99887766 immediately without F5
    expect(document.body.querySelector('[data-testid="drawer-app-last-status"]')?.textContent?.trim()).toBe('Succeeded');
    expect(panel.text()).toContain('Succeeded');
    expect(panel.text()).toContain('99887766');
    expect(document.body.textContent).not.toContain(leakedSecret);
    panel.unmount();
  });

  it('C3.4 syncs stale status on loadDrawerData, ignores getDeployApp 500 without throwing into UI, and drops stale getDeployApp on app switch', async () => {
    const staleAppGetResolver: { fn: ((r: Response) => void) | null } = { fn: null };
    let failGetApp = false;
    const failedApp = makeApp({
      id: APP_ID,
      last_status: DEPLOY_APP_STATUS.FAILED,
      updated_at: '2026-12-10T14:10:00Z',
    });

    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.endsWith(`/api/v1/deploy/apps/${APP_ID}`) && method === 'GET') {
        if (failGetApp) {
          return Promise.resolve(
            jsonRes({ error: { code: 'INTERNAL', message: 'transient db blip', request_id: 'e500' } }, 500),
          );
        }
        return new Promise<Response>((resolve) => {
          staleAppGetResolver.fn = resolve;
        });
      }
      if (url.endsWith(`/api/v1/deploy/apps/${APP_ID_2}`) && method === 'GET') {
        return Promise.resolve(
          jsonRes({
            data: makeApp({ id: APP_ID_2, name: 'App Two', slug: 'app-two', last_status: DEPLOY_APP_STATUS.FAILED, updated_at: '2026-12-10T14:11:00Z' }),
            meta: { request_id: 'a2-get' },
          }),
        );
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'def' } }));
    });

    const drawer = mount(DeployAppDetailDrawer, {
      props: {
        open: true,
        app: makeApp({ id: APP_ID, last_status: DEPLOY_APP_STATUS.QUEUED }),
        workspaceId: WS_ID,
        isAdmin: true,
        isOperatorOrHigher: true,
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // Switch to APP_ID_2 while APP_ID's getDeployApp is still pending
    await drawer.setProps({
      app: makeApp({ id: APP_ID_2, name: 'App Two', slug: 'app-two', last_status: DEPLOY_APP_STATUS.QUEUED }),
    });
    await flushPromises();

    // loadDrawerData synced APP_ID_2's stale QUEUED -> FAILED status
    const updatesAfterSwitch = (drawer.emitted('updated') ?? []).map((e) => e[0] as DeployAppDto);
    expect(updatesAfterSwitch.some((a) => a.id === APP_ID_2 && a.last_status === DEPLOY_APP_STATUS.FAILED)).toBe(true);

    // Resolve stale APP_ID getDeployApp late -> must be dropped by epoch/appId guard
    staleAppGetResolver.fn?.(jsonRes({ data: failedApp, meta: { request_id: 'late' } }));
    await flushPromises();
    const updatesAfterLate = (drawer.emitted('updated') ?? []).map((e) => e[0] as DeployAppDto);
    expect(updatesAfterLate.some((a) => a.id === APP_ID)).toBe(false);

    // Transient 500 on getDeployApp must NOT surface error banner into drawer UI (logged via console.warn only)
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    failGetApp = true;
    await drawer.setProps({ app: makeApp({ id: APP_ID, last_status: DEPLOY_APP_STATUS.IDLE }) });
    await flushPromises();
    expect(document.body.querySelector('.alert-banner')).toBeNull();
    expect(warnSpy).toHaveBeenCalledTimes(1);
    drawer.unmount();
  });
});
