import { nextTick } from 'vue';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ui from '@nuxt/ui/vue-plugin';
import {
  DEPLOY_APP_STATUS,
  DEPLOY_BUILD_KIND,
  DEPLOY_RELEASE_STATUS,
  DEPLOY_TRIGGER_KIND,
  buildDeployAppCreateApprovalPayload,
  buildDeployAppUpdateApprovalPayload,
  computeDotEnvDiff,
  exportMaskSafeEnvTemplate,
  parseDotEnvText,
  validateTagPatternClient,
  validateWatchPathsClient,
  type DeployAppDto,
  type DeployEnvVarDto,
  type DeployReleaseDiffDto,
  type DeployReleaseDto,
} from '@/api/deployApps';
import {
  GIT_DELIVERY_STATUS,
  GIT_PROVIDER_KIND,
  isDeliveryReplayable,
  type GitProviderDto,
  type GitWebhookDeliveryDto,
} from '@/api/gitHub';
import { CAPABILITY, GRANT_EFFECT, RESOURCE_KIND, type EffectivePermissionsDto } from '@/api/iam';
import { clearAllSwrCache } from '@/composables/useSwrQuery';
import DeployAppDetailDrawer from '@/components/automation/DeployAppDetailDrawer.vue';
import DeployAppEnvVaultTab from '@/components/automation/DeployAppEnvVaultTab.vue';
import DeployAppModal from '@/components/automation/DeployAppModal.vue';
import DeployReleaseDiffModal from '@/components/automation/DeployReleaseDiffModal.vue';
import GitDeliveriesTab from '@/components/github/GitDeliveriesTab.vue';
import { useAuthStore, type WorkspaceRole } from '@/stores/authStore';

const WS_ID = '11111111-2222-4333-8444-555555559201';
const ADMIN_ID = 'aaaa1111-2222-4333-8444-555555559201';
const OP_NO_TRIGGER_ID = 'aaaa1111-2222-4333-8444-555555559202';
const NODE_1_ID = 'bbbb1111-2222-4333-8444-555555559201';
const APP_1_ID = 'cccc1111-2222-4333-8444-555555559201';
const REL_1_ID = 'dddd1111-2222-4333-8444-555555559201';
const REL_2_ID = 'dddd1111-2222-4333-8444-555555559202';
const PROVIDER_1_ID = 'eeee1111-2222-4333-8444-555555559201';
const DELIVERY_1_ID = 'ffff1111-2222-4333-8444-555555559201';
const DELIVERY_INVALID_ID = 'ffff1111-2222-4333-8444-555555559202';

const TEST_SESSION_TOKEN = ['tok', 'stage9', 'm92', 'deploy'].join('-');
const SYNTHETIC_ENV_SECRET = ['synth', 'secret', 'val', 'm92'].join('_');

function jsonRes(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function seedSession(opts: {
  id?: string;
  role: WorkspaceRole;
  permissions?: EffectivePermissionsDto | null;
}): void {
  const auth = useAuthStore();
  auth.setSession(TEST_SESSION_TOKEN, {
    id: opts.id ?? ADMIN_ID,
    email: `${opts.role}@local`,
    display_name: opts.role.toUpperCase(),
    role: opts.role,
    workspace_id: WS_ID,
    totp_enabled: true,
    is_superadmin: false,
    governance_mode: 'solo_devops',
    workspaces: [
      {
        id: WS_ID,
        name: 'Ops Core',
        role: opts.role,
        governance_mode: 'solo_devops',
      },
    ],
  });
  auth.setPermissions(opts.permissions ?? null);
}

function makeSampleApp(overrides: Partial<DeployAppDto> = {}): DeployAppDto {
  return {
    id: APP_1_ID,
    workspace_id: WS_ID,
    name: 'Monorepo Billing API',
    slug: 'billing-api',
    build_kind: DEPLOY_BUILD_KIND.DOCKERFILE,
    node_id: NODE_1_ID,
    cluster_id: null,
    k8s_namespace: null,
    repo_url: 'https://example.com/acme/monorepo.git',
    branch: 'main',
    git_username: null,
    dockerfile_path: 'services/billing/Dockerfile',
    compose_path: null,
    manifest_path: null,
    build_context_dir: 'services/billing',
    target_port: 8080,
    host_port: 18080,
    public_domain: null,
    allow_bind_mounts: false,
    auto_deploy: true,
    require_approval: false,
    has_deploy_token: false,
    deploy_token_key_version: 1,
    webhook_secret_key_version: 1,
    webhook_url_path: `/api/v1/deploy/webhooks/${WS_ID}/${APP_1_ID}`,
    active_release_id: REL_2_ID,
    last_status: DEPLOY_APP_STATUS.SUCCEEDED,
    last_commit_sha: '2222222bbbbbbb',
    last_deployed_at: '2026-12-13T11:00:00Z',
    last_webhook_at: '2026-12-13T11:00:00Z',
    created_by: ADMIN_ID,
    created_at: '2026-12-10T00:00:00Z',
    updated_at: '2026-12-13T11:00:00Z',
    watch_paths: ['services/billing/**'],
    tag_pattern: 'v*',
    ...overrides,
  };
}

function makeSampleReleases(): DeployReleaseDto[] {
  return [
    {
      id: REL_2_ID,
      workspace_id: WS_ID,
      app_id: APP_1_ID,
      release_number: 2,
      trigger_kind: DEPLOY_TRIGGER_KIND.WEBHOOK,
      status: DEPLOY_RELEASE_STATUS.SUCCEEDED,
      branch: 'v1.2.0',
      commit_sha: '2222222bbbbbbb',
      image_tag: 'billing-api:rel-2',
      rollback_from_release_id: null,
      has_log: true,
      log_truncated: false,
      error_message: null,
      duration_ms: 4200,
      triggered_by: ADMIN_ID,
      started_at: '2026-12-13T11:00:00Z',
      finished_at: '2026-12-13T11:00:04Z',
    },
    {
      id: REL_1_ID,
      workspace_id: WS_ID,
      app_id: APP_1_ID,
      release_number: 1,
      trigger_kind: DEPLOY_TRIGGER_KIND.MANUAL,
      status: DEPLOY_RELEASE_STATUS.SUCCEEDED,
      branch: 'main',
      commit_sha: '1111111aaaaaaa',
      image_tag: 'billing-api:rel-1',
      rollback_from_release_id: null,
      has_log: true,
      log_truncated: false,
      error_message: null,
      duration_ms: 3800,
      triggered_by: ADMIN_ID,
      started_at: '2026-12-12T10:00:00Z',
      finished_at: '2026-12-12T10:00:03Z',
    },
  ];
}

function makeSampleEnvVars(): DeployEnvVarDto[] {
  return [
    {
      id: '1111aaaa-2222-4333-8444-555555559201',
      app_id: APP_1_ID,
      env_key: 'LOG_LEVEL',
      value: 'info',
      has_value: true,
      is_secret: false,
      is_build_arg: false,
      key_version: 1,
      created_at: '2026-12-10T00:00:00Z',
      updated_at: '2026-12-10T00:00:00Z',
    },
    {
      id: '1111aaaa-2222-4333-8444-555555559202',
      app_id: APP_1_ID,
      env_key: 'STRIPE_KEY',
      value: null,
      has_value: true,
      is_secret: true,
      is_build_arg: false,
      key_version: 1,
      created_at: '2026-12-10T00:00:00Z',
      updated_at: '2026-12-10T00:00:00Z',
    },
  ];
}

function makeSampleDiff(): DeployReleaseDiffDto {
  const [r2, r1] = makeSampleReleases();
  return {
    app_id: APP_1_ID,
    base_release: r1,
    target_release: r2,
    commit_changed: true,
    git_ref_changed: true,
    image_tag_diff: { from: 'billing-api:rel-1', to: 'billing-api:rel-2', changed: true },
    active_slot_diff: { from: 'blue', to: 'green', changed: true },
    build_log_line_delta: 14,
    current_env_key_count: 3,
    env_keys_added: ['NEW_FLAG'],
    env_keys_removed: ['OLD_FLAG'],
    env_keys_value_changed: ['STRIPE_KEY'],
  };
}

function makeSampleProvider(): GitProviderDto {
  return {
    id: PROVIDER_1_ID,
    workspace_id: WS_ID,
    name: 'Acme GitHub',
    provider_kind: GIT_PROVIDER_KIND.GITHUB,
    api_base_url: 'https://api.github.com',
    account_login: 'acme',
    has_auth_token: true,
    auth_token_key_version: 1,
    webhook_secret_key_version: 1,
    webhook_ingest_path: `/api/v1/git-hub/webhooks/${WS_ID}/${PROVIDER_1_ID}/ingest`,
    last_verified_at: '2026-12-13T09:00:00Z',
    last_error: null,
    created_by: ADMIN_ID,
    created_at: '2026-12-10T00:00:00Z',
    updated_at: '2026-12-13T09:00:00Z',
  };
}

function makeSampleDeliveries(): GitWebhookDeliveryDto[] {
  return [
    {
      id: DELIVERY_1_ID,
      workspace_id: WS_ID,
      provider_id: PROVIDER_1_ID,
      external_delivery_id: 'gh-del-1',
      event_kind: 'push',
      repo_full_name: 'acme/monorepo',
      ref_name: 'refs/heads/main',
      commit_sha: '2222222bbbbbbb',
      actor_login: 'alice',
      signature_valid: true,
      status: GIT_DELIVERY_STATUS.IGNORED,
      linked_deploy_app_id: null,
      linked_release_id: null,
      payload_summary_json: { ref: 'refs/heads/main', changed_files: ['services/billing/main.rs'] },
      received_at: '2026-12-13T11:00:00Z',
    },
    {
      id: DELIVERY_INVALID_ID,
      workspace_id: WS_ID,
      provider_id: PROVIDER_1_ID,
      external_delivery_id: 'gh-del-bad',
      event_kind: 'push',
      repo_full_name: 'acme/monorepo',
      ref_name: 'refs/heads/main',
      commit_sha: '3333333ccccccc',
      actor_login: 'mallory',
      signature_valid: false,
      status: GIT_DELIVERY_STATUS.FAILED,
      linked_deploy_app_id: null,
      linked_release_id: null,
      payload_summary_json: {},
      received_at: '2026-12-13T10:50:00Z',
    },
  ];
}

describe('Stage 9 M9.2: Monorepo watch_paths/Tags, Bulk .env Studio, Delivery Replay & Release Diff', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    clearAllSwrCache();
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  // =========================================================================
  // Class 1: Wire Contracts, Pure Parsers, 4-Eyes Parity & UI Flows
  // =========================================================================
  it('C1: parses .env files, rejects proxy/invalid keys, computes diff, exports mask-safe template, and matches watch_paths/tag_pattern 4-Eyes payload', () => {
    const parsed = parseDotEnvText(
      `# comment\nexport LOG_LEVEL="debug"\nNEW_API_KEY=${SYNTHETIC_ENV_SECRET}\n`,
    );
    expect(parsed.errors).toHaveLength(0);
    expect(parsed.entries.map((e) => e.key)).toEqual(['LOG_LEVEL', 'NEW_API_KEY']);
    expect(parsed.entries[0].value).toBe('debug');

    const diff = computeDotEnvDiff(parsed.entries, makeSampleEnvVars());
    expect(diff.find((r) => r.key === 'LOG_LEVEL')?.status).toBe('updated');
    expect(diff.find((r) => r.key === 'NEW_API_KEY')?.status).toBe('added');

    const tpl = exportMaskSafeEnvTemplate(makeSampleEnvVars());
    expect(tpl).toContain('LOG_LEVEL=info');
    expect(tpl).toContain('STRIPE_KEY=');
    expect(tpl).not.toContain('null');

    const bad = parseDotEnvText('HTTP_PROXY=http://evil.local\nINVALID-KEY=1\n');
    expect(bad.errors.some((e) => e.includes('HTTP_PROXY'))).toBe(true);
    expect(bad.errors.some((e) => e.includes('INVALID-KEY'))).toBe(true);

    expect(validateWatchPathsClient(['services/api/**', 'libs/shared/'])).toBeNull();
    expect(validateWatchPathsClient(['../etc/passwd'])).not.toBeNull();
    expect(validateTagPatternClient('v*')).toBeNull();
    expect(validateTagPatternClient('bad tag')).not.toBeNull();

    const createPayload = buildDeployAppCreateApprovalPayload({
      slug: 'billing-api',
      build_kind: DEPLOY_BUILD_KIND.DOCKERFILE,
      node_id: NODE_1_ID,
      repo_url: 'https://example.com/acme/monorepo.git',
      watch_paths: ['./services/billing/**', 'packages/common/**', 'services/billing/**'],
      tag_pattern: 'v*',
    });
    expect(createPayload.watch_paths).toEqual(['services/billing/**', 'packages/common/**']);
    expect(createPayload.tag_pattern).toBe('v*');

    const updatePayload = buildDeployAppUpdateApprovalPayload(
      APP_1_ID,
      {
        slug: 'billing-api',
        build_kind: DEPLOY_BUILD_KIND.DOCKERFILE,
        node_id: NODE_1_ID,
        repo_url: 'https://example.com/acme/monorepo.git',
        git_provider_id: PROVIDER_1_ID,
        repo_full_name: 'acme/monorepo',
        watch_paths: [],
      },
      { clear_tag_pattern: true, clear_git_provider: true },
    );
    expect(updatePayload.clear_tag_pattern).toBe(true);
    expect(updatePayload.tag_pattern).toBeUndefined();
    expect(updatePayload.clear_git_provider).toBe(true);
    expect(updatePayload.git_provider_id).toBeUndefined();
    expect(updatePayload.repo_full_name).toBeUndefined();

    // isDeliveryReplayable rejects ref_deleted === true (matching backend webhooks.rs / replay_and_match.rs)
    const [validDelivery] = makeSampleDeliveries();
    expect(isDeliveryReplayable(validDelivery)).toBe(true);
    expect(
      isDeliveryReplayable({
        ...validDelivery,
        payload_summary_json: { ref_deleted: true },
      }),
    ).toBe(false);
  });

  it('C1: DeployAppDetailDrawer delegates Bulk .env Import (batched PUT /env + buffer wipe) and Release Diff modal', async () => {
    seedSession({ role: 'admin' });
    const putBodies: Array<Record<string, unknown>> = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes(`/releases/${REL_2_ID}/diff`)) {
        return jsonRes({ data: makeSampleDiff(), meta: {} });
      }
      if (url.includes('/releases') && url.endsWith('/log')) {
        return jsonRes({
          data: {
            release_id: REL_2_ID,
            app_id: APP_1_ID,
            release_number: 2,
            status: DEPLOY_RELEASE_STATUS.SUCCEEDED,
            build_log: 'build ok',
            log_truncated: false,
            error_message: null,
            duration_ms: 4200,
          },
          meta: {},
        });
      }
      if (url.includes('/releases')) {
        return jsonRes({ data: makeSampleReleases(), meta: {} });
      }
      if (url.includes('/env') && method === 'GET') {
        return jsonRes({ data: makeSampleEnvVars(), meta: {} });
      }
      if (url.includes('/env') && method === 'PUT') {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        putBodies.push(body);
        return jsonRes({ data: makeSampleEnvVars(), meta: {} });
      }
      if (url.endsWith(`/api/v1/deploy/apps/${APP_1_ID}`)) {
        return jsonRes({ data: makeSampleApp(), meta: {} });
      }
      return jsonRes({ data: [], meta: {} });
    });

    const wrapper = mount(DeployAppDetailDrawer, {
      props: {
        open: true,
        app: makeSampleApp(),
        workspaceId: WS_ID,
        isAdmin: true,
        isOperatorOrHigher: true,
      },
      global: {
        plugins: [ui],
        stubs: { Teleport: true },
      },
    });
    await flushPromises();

    // Open Release Diff modal from Releases tab
    const diffBtn = wrapper.find(`[data-testid="diff-release-${REL_2_ID}"]`);
    expect(diffBtn.exists()).toBe(true);
    await diffBtn.trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="release-diff-modal"]').exists()).toBe(true);
    expect(wrapper.text()).toContain('+NEW_FLAG');
    expect(wrapper.text()).toContain('-OLD_FLAG');
    expect(wrapper.text()).toContain('~STRIPE_KEY');
    expect(wrapper.text()).toContain('billing-api:rel-2');

    // Switch to Env Vault tab and run Bulk .env import
    await wrapper.find('[data-testid="deploy-subtab-env"]').trigger('click');
    await nextTick();
    await wrapper.find('[data-testid="env-bulk-import-open-btn"]').trigger('click');
    await nextTick();

    const bulkArea = wrapper.find('[data-testid="env-bulk-textarea"]');
    expect(bulkArea.exists()).toBe(true);
    await bulkArea.setValue(`LOG_LEVEL=warn\nBULK_TOKEN=${SYNTHETIC_ENV_SECRET}\n`);
    await wrapper.find('[data-testid="env-bulk-apply-btn"]').trigger('click');
    await flushPromises();

    expect(putBodies).toHaveLength(1);
    const entries = putBodies[0].entries as Array<Record<string, unknown>>;
    expect(entries).toHaveLength(2);
    expect(entries.map((e) => e.key)).toEqual(['LOG_LEVEL', 'BULK_TOKEN']);
    // Plaintext buffer strictly wiped after submit
    expect(wrapper.html()).not.toContain(SYNTHETIC_ENV_SECRET);
  });

  it('C1: DeployAppModal submits monorepo watch_paths chips and tag_pattern', async () => {
    seedSession({ role: 'admin' });
    const capturedPosts: Array<Record<string, unknown>> = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (_input, init) => {
      if (init?.body && typeof init.body === 'string') {
        capturedPosts.push(JSON.parse(init.body) as Record<string, unknown>);
      }
      return jsonRes({ data: makeSampleApp(), meta: {} }, 201);
    });

    const wrapper = mount(DeployAppModal, {
      props: {
        open: true,
        app: null,
        hosts: [
          {
            id: NODE_1_ID,
            workspace_id: WS_ID,
            cluster_id: null,
            hostname: 'docker-1',
            runtime_kind: 'docker',
            status: 'online',
            agent_version: '0.9.0',
            os_arch: 'linux/amd64',
            host_shell_enabled: false,
            last_heartbeat_at: '2026-12-13T11:00:00Z',
            checked_at: '2026-12-13T11:00:00Z',
            metadata: {},
            tunnel_connected: true,
            tunnel_rtt_ms: 8,
            dropped_logs_total: 0,
            created_at: '2026-12-10T00:00:00Z',
            updated_at: '2026-12-13T11:00:00Z',
          },
        ],
        clusters: [],
      },
      global: {
        plugins: [ui],
        stubs: { Teleport: true },
      },
    });
    await flushPromises();

    await wrapper.find('[data-testid="deploy-app-name-input"]').setValue('Billing API');
    await wrapper.find('[data-testid="deploy-app-repo-input"]').setValue('https://example.com/acme/monorepo.git');
    await wrapper.find('[data-testid="deploy-watch-path-input"]').setValue('services/billing/**');
    await wrapper.find('[data-testid="deploy-watch-path-add-btn"]').trigger('click');
    await wrapper.find('[data-testid="deploy-tag-pattern-input"]').setValue('v*');

    await wrapper.find('form').trigger('submit');
    await flushPromises();

    expect(capturedPosts).toHaveLength(1);
    expect(capturedPosts[0].watch_paths).toEqual(['services/billing/**']);
    expect(capturedPosts[0].tag_pattern).toBe('v*');
  });

  it('C1 & C3: GitDeliveriesTab replays signed push delivery, shows skipped counts, and locks duplicate clicks', async () => {
    seedSession({ role: 'admin' });
    const deferred: { resolve: ((res: Response) => void) | null } = { resolve: null };
    let replayCount = 0;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes(`/api/v1/git-hub/deliveries/${DELIVERY_1_ID}/replay`) && method === 'POST') {
        replayCount += 1;
        return new Promise<Response>((resolve) => {
          deferred.resolve = resolve;
        });
      }
      return jsonRes({ data: { items: makeSampleDeliveries(), next_cursor: null }, meta: {} });
    });

    const wrapper = mount(GitDeliveriesTab, {
      props: { providers: [makeSampleProvider()] },
      global: { plugins: [ui] },
    });
    await flushPromises();

    // Valid push delivery shows Replay button; invalid signature delivery does NOT
    const replayBtn = wrapper.find(`[data-testid="delivery-replay-btn-${DELIVERY_1_ID}"]`);
    expect(replayBtn.exists()).toBe(true);
    expect(wrapper.find(`[data-testid="delivery-replay-btn-${DELIVERY_INVALID_ID}"]`).exists()).toBe(false);

    // Rapid double click only fires 1 POST
    await replayBtn.trigger('click');
    await nextTick();
    await replayBtn.trigger('click');
    await nextTick();
    expect(replayCount).toBe(1);
    expect((replayBtn.element as HTMLButtonElement).disabled).toBe(true);

    deferred.resolve?.(
      jsonRes({
        data: {
          delivery_id: DELIVERY_1_ID,
          provider_id: PROVIDER_1_ID,
          trigger_source: 'webhook_replay',
          triggered_releases: [
            {
              app_id: APP_1_ID,
              app_slug: 'billing-api',
              release_id: REL_2_ID,
              release_number: 3,
              branch: 'main',
              commit_sha: '2222222bbbbbbb',
              trigger_source: 'webhook_replay',
            },
          ],
          skipped_unauthorized_count: 2,
          skipped_conflict_count: 0,
          matched_count: 3,
        },
        meta: {},
      }),
    );
    await flushPromises();

    expect(wrapper.find('[data-testid="delivery-replay-notice"]').text()).toContain('1 triggered');
    expect(wrapper.text()).toContain('2 skipped (unauthorized)');
  });

  // =========================================================================
  // Class 2: IAM Capability Hiding & Direct Diff Modal Error Handling
  // =========================================================================
  it('C2: GitDeliveriesTab hides Replay button when user has github:manage without deploy:trigger', async () => {
    seedSession({
      id: OP_NO_TRIGGER_ID,
      role: 'operator',
      permissions: {
        workspace_id: WS_ID,
        user_id: OP_NO_TRIGGER_ID,
        base_role: 'operator',
        is_superadmin: false,
        custom_policy_only: true,
        allowed_cluster_ids: null,
        allowed_namespaces: null,
        assigned_roles: [],
        effective_capabilities: [CAPABILITY.GITHUB_MANAGE],
        grants: [
          {
            effect: GRANT_EFFECT.ALLOW,
            capability: CAPABILITY.GITHUB_MANAGE,
            resource_kind: RESOURCE_KIND.WILDCARD,
            resource_id: null,
          },
        ],
      },
    });

    vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
      jsonRes({ data: { items: makeSampleDeliveries(), next_cursor: null }, meta: {} }),
    );

    const wrapper = mount(GitDeliveriesTab, {
      props: { providers: [makeSampleProvider()] },
      global: { plugins: [ui] },
    });
    await flushPromises();

    expect(wrapper.find(`[data-testid="delivery-replay-btn-${DELIVERY_1_ID}"]`).exists()).toBe(false);
  });

  it('C2: DeployReleaseDiffModal handles 403/error gracefully without crashing', async () => {
    seedSession({ role: 'viewer' });
    vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
      jsonRes({ error: { code: 'FORBIDDEN', message: 'Insufficient deploy:read permission' } }, 403),
    );

    const wrapper = mount(DeployReleaseDiffModal, {
      props: {
        open: true,
        appId: APP_1_ID,
        targetRelease: makeSampleReleases()[0],
        releases: makeSampleReleases(),
      },
      global: {
        plugins: [ui],
        stubs: { Teleport: true },
      },
    });
    await flushPromises();

    expect(wrapper.find('[role="alert"]').text()).toContain('Insufficient deploy:read permission');
  });

  it('C2 & C3: DeployAppEnvVaultTab wipes bulk secrets on toolbar close and computes 4-Eyes payload immediately from live bulkRawText', async () => {
    seedSession({ role: 'admin' });
    const approvalBodies: Array<Record<string, unknown>> = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes('/api/v1/approvals') && method === 'POST') {
        approvalBodies.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
        return jsonRes({
          data: {
            id: '11112222-3333-4444-8555-666677778888',
            status: 'pending',
          },
          meta: {},
        }, 201);
      }
      return jsonRes({ data: [], meta: {} });
    });

    const auth = useAuthStore();
    auth.setSession(TEST_SESSION_TOKEN, {
      id: ADMIN_ID,
      email: 'admin@local',
      display_name: 'ADMIN',
      role: 'admin',
      workspace_id: WS_ID,
      totp_enabled: true,
      is_superadmin: false,
      governance_mode: 'team_four_eyes',
      workspaces: [{ id: WS_ID, name: 'Ops Core', role: 'admin', governance_mode: 'team_four_eyes' }],
    });

    const wrapper = mount(DeployAppEnvVaultTab, {
      props: {
        app: makeSampleApp({ require_approval: true }),
        envVars: makeSampleEnvVars(),
        loading: false,
        canMutateEnv: true,
        needsEnvGov: true,
        isAdmin: true,
      },
      global: { plugins: [ui] },
    });
    await flushPromises();

    // Open bulk studio, paste secret immediately, and verify 4-Eyes bar receives live keys before debounce fires
    await wrapper.find('[data-testid="env-bulk-import-open-btn"]').trigger('click');
    await nextTick();
    await wrapper.find('[data-testid="env-bulk-textarea"]').setValue(`FIRST_KEY=1\nLIVE_SECRET=${SYNTHETIC_ENV_SECRET}\n`);
    await nextTick();

    const queueBtn = wrapper.find('[data-testid="four-eyes-request-btn"]');
    expect(queueBtn.exists()).toBe(true);
    await queueBtn.trigger('click');
    await flushPromises();
    expect(approvalBodies).toHaveLength(1);
    const payload = approvalBodies[0].payload as Record<string, unknown>;
    expect(payload.keys).toEqual(['FIRST_KEY', 'LIVE_SECRET']);

    // Clicking toolbar toggle button to close MUST wipe secret buffer
    await wrapper.find('[data-testid="env-bulk-import-open-btn"]').trigger('click');
    await nextTick();
    expect(wrapper.find('[data-testid="env-bulk-studio"]').exists()).toBe(false);
    await wrapper.find('[data-testid="env-bulk-import-open-btn"]').trigger('click');
    await nextTick();
    expect((wrapper.find('[data-testid="env-bulk-textarea"]').element as HTMLTextAreaElement).value).toBe('');
  });

  it('C2: GitDeliveriesTab enforces per-provider RESOURCE_KIND.GIT_PROVIDER IAM gating for Replay button', async () => {
    const PROVIDER_2_ID = 'eeee1111-2222-4333-8444-555555559202';
    const DELIVERY_P2_ID = 'ffff1111-2222-4333-8444-555555559209';
    seedSession({
      id: OP_NO_TRIGGER_ID,
      role: 'operator',
      permissions: {
        workspace_id: WS_ID,
        user_id: OP_NO_TRIGGER_ID,
        base_role: 'operator',
        is_superadmin: false,
        custom_policy_only: true,
        allowed_cluster_ids: null,
        allowed_namespaces: null,
        assigned_roles: [],
        effective_capabilities: [CAPABILITY.GITHUB_MANAGE, CAPABILITY.DEPLOY_TRIGGER],
        grants: [
          {
            effect: GRANT_EFFECT.ALLOW,
            capability: CAPABILITY.GITHUB_MANAGE,
            resource_kind: RESOURCE_KIND.GIT_PROVIDER,
            resource_id: PROVIDER_1_ID,
          },
          {
            effect: GRANT_EFFECT.ALLOW,
            capability: CAPABILITY.DEPLOY_TRIGGER,
            resource_kind: RESOURCE_KIND.WILDCARD,
            resource_id: null,
          },
        ],
      },
    });

    const [d1] = makeSampleDeliveries();
    const d2: GitWebhookDeliveryDto = {
      ...d1,
      id: DELIVERY_P2_ID,
      provider_id: PROVIDER_2_ID,
      external_delivery_id: 'gh-del-p2',
    };
    vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
      jsonRes({ data: { items: [d1, d2], next_cursor: null }, meta: {} }),
    );

    const wrapper = mount(GitDeliveriesTab, {
      props: { providers: [makeSampleProvider()] },
      global: { plugins: [ui] },
    });
    await flushPromises();

    expect(wrapper.find(`[data-testid="delivery-replay-btn-${DELIVERY_1_ID}"]`).exists()).toBe(true);
    expect(wrapper.find(`[data-testid="delivery-replay-btn-${DELIVERY_P2_ID}"]`).exists()).toBe(false);
  });
});
