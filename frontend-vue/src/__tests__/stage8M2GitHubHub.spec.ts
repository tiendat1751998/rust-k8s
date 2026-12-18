import { nextTick } from 'vue';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ui from '@nuxt/ui/vue-plugin';
import { canonicalJsonStringify, formatApprovalActionLabel } from '@/api/approvals';
import {
  DEPLOY_BUILD_KIND,
  buildDeployAppCreateApprovalPayload,
  buildDeployAppUpdateApprovalPayload,
} from '@/api/deployApps';
import {
  ACTION_GIT_PROVIDER_DELETE,
  ACTION_GIT_PROVIDER_MUTATE,
  DEFAULT_GITHUB_API_BASE_URL,
  DEFAULT_GITLAB_API_BASE_URL,
  GIT_DELIVERY_STATUS,
  GIT_PROVIDER_KIND,
  GIT_PR_STATE,
  GIT_TRACEABILITY_SYNC_STATE,
  MIN_GIT_WEBHOOK_SECRET_LEN,
  buildGitProviderCreateApprovalPayload,
  buildGitProviderDeleteApprovalPayload,
  buildGitProviderUpdateApprovalPayload,
  buildGitWebhookRegisterApprovalPayload,
  listGitRepos,
  safeExternalHttpUrl,
  sha256Hex,
  validateOptionalWebhookSecret,
  validateRepoFullName,
  type GitBranchDto,
  type GitCommitDto,
  type GitProviderDto,
  type GitPullRequestDto,
  type GitRepoDto,
  type GitTraceabilityRowDto,
  type GitWebhookDeliveryDto,
} from '@/api/gitHub';
import {
  CAPABILITY,
  GRANT_EFFECT,
  RESOURCE_KIND,
  ROUTE_CAPABILITY_MAP,
  type EffectivePermissionsDto,
} from '@/api/iam';
import { clearAllSwrCache } from '@/composables/useSwrQuery';
import BaseIcon from '@/components/common/BaseIcon.vue';
import AppSidebar from '@/components/layout/AppSidebar.vue';
import CommandPaletteModal from '@/components/layout/CommandPaletteModal.vue';
import MobileBottomBar from '@/components/layout/MobileBottomBar.vue';
import GitHubHubView from '@/views/GitHubHubView.vue';
import { CANONICAL_ROUTES, createAppRouter } from '@/router';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore, type WorkspaceRole } from '@/stores/authStore';

const WS_A = '11111111-2222-4333-8444-555555555511';
const WS_B = '11111111-2222-4333-8444-555555555512';
const ADMIN_ID = 'aaaa1111-2222-4333-8444-555555555511';
const USER_A_ID = 'aaaa1111-2222-4333-8444-555555555512';
const USER_B_ID = 'aaaa1111-2222-4333-8444-555555555513';
const USER_C_ID = 'aaaa1111-2222-4333-8444-555555555514';
const PROVIDER_1_ID = 'bbbb1111-2222-4333-8444-555555555511';
const PROVIDER_2_ID = 'bbbb1111-2222-4333-8444-555555555512';
const APP_1_ID = 'cccc1111-2222-4333-8444-555555555511';
const RELEASE_1_ID = 'dddd1111-2222-4333-8444-555555555511';
const APPROVAL_ID = '99991111-2222-4333-8444-555555555588';

const SYNTHETIC_PAT_1 = ['pat', 'synthetic', 'stage8m2', 'alpha01'].join('_');
const SYNTHETIC_PAT_2 = ['pat', 'synthetic', 'stage8m2', 'bravo02'].join('_');
const SYNTHETIC_WH_SECRET_1 = ['whsec', 'synthetic', 'stage8m2', 'one'].join('_');
const SYNTHETIC_WH_SECRET_2 = ['whsec', 'synthetic', 'stage8m2', 'two'].join('_');

function jsonRes(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function seedSession(opts: {
  id: string;
  role: WorkspaceRole;
  isSuperadmin?: boolean;
  workspaceId?: string;
  governanceMode?: 'solo_devops' | 'team_four_eyes';
  permissions?: EffectivePermissionsDto | null;
}): void {
  const auth = useAuthStore();
  const wsId = opts.workspaceId ?? WS_A;
  auth.setSession('tok-stage8-m82-test', {
    id: opts.id,
    email: `${opts.role}@local`,
    display_name: opts.role.toUpperCase(),
    role: opts.role,
    workspace_id: wsId,
    totp_enabled: true,
    is_superadmin: opts.isSuperadmin ?? false,
    governance_mode: opts.governanceMode ?? 'team_four_eyes',
    workspaces: [
      {
        id: wsId,
        name: 'Ops Core',
        role: opts.role,
        governance_mode: opts.governanceMode ?? 'team_four_eyes',
      },
      {
        id: WS_B,
        name: 'Staging Ops',
        role: opts.role,
        governance_mode: opts.governanceMode ?? 'team_four_eyes',
      },
    ],
  });
  auth.setPermissions(opts.permissions ?? null);
}

function makeUserA(): EffectivePermissionsDto {
  return {
    workspace_id: WS_A,
    user_id: USER_A_ID,
    base_role: 'operator',
    is_superadmin: false,
    custom_policy_only: true,
    allowed_cluster_ids: null,
    allowed_namespaces: null,
    assigned_roles: [],
    effective_capabilities: [CAPABILITY.DEPLOY_READ],
    grants: [
      {
        effect: GRANT_EFFECT.ALLOW,
        capability: CAPABILITY.DEPLOY_READ,
        resource_kind: RESOURCE_KIND.DEPLOY_APP,
        resource_id: APP_1_ID,
      },
    ],
  };
}

function makeUserB(): EffectivePermissionsDto {
  return {
    workspace_id: WS_A,
    user_id: USER_B_ID,
    base_role: 'operator',
    is_superadmin: false,
    custom_policy_only: true,
    allowed_cluster_ids: null,
    allowed_namespaces: null,
    assigned_roles: [],
    effective_capabilities: [CAPABILITY.GITHUB_MANAGE, CAPABILITY.DEPLOY_READ],
    grants: [
      {
        effect: GRANT_EFFECT.ALLOW,
        capability: CAPABILITY.GITHUB_MANAGE,
        resource_kind: RESOURCE_KIND.WILDCARD,
        resource_id: null,
      },
      {
        effect: GRANT_EFFECT.ALLOW,
        capability: CAPABILITY.DEPLOY_READ,
        resource_kind: RESOURCE_KIND.WILDCARD,
        resource_id: null,
      },
    ],
  };
}

function makeGitHubOnlyUser(): EffectivePermissionsDto {
  return {
    workspace_id: WS_A,
    user_id: USER_B_ID,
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
  };
}

function makeUserC(): EffectivePermissionsDto {
  return {
    workspace_id: WS_A,
    user_id: USER_C_ID,
    base_role: 'viewer',
    is_superadmin: false,
    custom_policy_only: true,
    allowed_cluster_ids: null,
    allowed_namespaces: null,
    assigned_roles: [],
    effective_capabilities: [CAPABILITY.REDIS_READ, CAPABILITY.REDIS_WRITE],
    grants: [
      {
        effect: GRANT_EFFECT.ALLOW,
        capability: CAPABILITY.REDIS_READ,
        resource_kind: RESOURCE_KIND.WILDCARD,
        resource_id: null,
      },
      {
        effect: GRANT_EFFECT.ALLOW,
        capability: CAPABILITY.REDIS_WRITE,
        resource_kind: RESOURCE_KIND.WILDCARD,
        resource_id: null,
      },
    ],
  };
}

function makeSampleProvider(overrides: Partial<GitProviderDto> = {}): GitProviderDto {
  return {
    id: PROVIDER_1_ID,
    workspace_id: WS_A,
    name: 'Prod GitHub',
    provider_kind: GIT_PROVIDER_KIND.GITHUB,
    api_base_url: DEFAULT_GITHUB_API_BASE_URL,
    account_login: 'acme-bot',
    has_auth_token: true,
    auth_token_key_version: 1,
    webhook_secret_key_version: 1,
    webhook_ingest_path: `/api/v1/git-hub/webhooks/${WS_A}/${PROVIDER_1_ID}/ingest`,
    last_verified_at: '2026-12-12T03:00:00Z',
    last_error: null,
    created_by: ADMIN_ID,
    created_at: '2026-12-10T00:00:00Z',
    updated_at: '2026-12-12T03:00:00Z',
    ...overrides,
  };
}

function makeSampleRepo(overrides: Partial<GitRepoDto> = {}): GitRepoDto {
  return {
    id: 'repo-1',
    full_name: 'acme/platform/api-gateway',
    name: 'api-gateway',
    default_branch: 'main',
    private: true,
    html_url: 'https://github.com/acme/platform/api-gateway',
    clone_url: 'https://github.com/acme/platform/api-gateway.git',
    description: 'Core Rust API gateway',
    updated_at: '2026-12-12T02:45:00Z',
    ...overrides,
  };
}

function makeSampleBranch(overrides: Partial<GitBranchDto> = {}): GitBranchDto {
  return {
    name: 'main',
    commit_sha: 'abcdef1234567890abcdef1234567890abcdef12',
    protected: true,
    ...overrides,
  };
}

function makeSampleCommit(overrides: Partial<GitCommitDto> = {}): GitCommitDto {
  return {
    sha: 'abcdef1234567890abcdef1234567890abcdef12',
    short_sha: 'abcdef1',
    message: 'feat(deploy): tighten blue-green health probe',
    author_name: 'Alice Ops',
    author_login: 'alice-ops',
    committed_at: '2026-12-12T02:30:00Z',
    html_url: 'https://github.com/acme/platform/api-gateway/commit/abcdef1',
    ...overrides,
  };
}

function makeSamplePr(overrides: Partial<GitPullRequestDto> = {}): GitPullRequestDto {
  return {
    number: 42,
    title: 'Harden webhook HMAC verification',
    state: 'open',
    author_login: 'bob-sec',
    head_branch: 'feat/hmac-verify',
    head_sha: '9876543210fedcba9876543210fedcba98765432',
    base_branch: 'main',
    draft: false,
    html_url: 'https://github.com/acme/platform/api-gateway/pull/42',
    created_at: '2026-12-11T10:00:00Z',
    updated_at: '2026-12-12T02:00:00Z',
    ...overrides,
  };
}

function makeSampleDelivery(overrides: Partial<GitWebhookDeliveryDto> = {}): GitWebhookDeliveryDto {
  return {
    id: 'del-1',
    workspace_id: WS_A,
    provider_id: PROVIDER_1_ID,
    external_delivery_id: 'gh-deliv-001',
    event_kind: 'push',
    repo_full_name: 'acme/platform/api-gateway',
    ref_name: 'refs/heads/main',
    commit_sha: 'abcdef1234567890abcdef1234567890abcdef12',
    actor_login: 'alice-ops',
    signature_valid: true,
    linked_deploy_app_id: APP_1_ID,
    linked_release_id: RELEASE_1_ID,
    status: GIT_DELIVERY_STATUS.DEPLOY_QUEUED,
    payload_summary_json: { ref: 'refs/heads/main', commits_count: 2 },
    received_at: '2026-12-12T02:31:00Z',
    ...overrides,
  };
}

function makeSampleTraceabilityRow(
  overrides: Partial<GitTraceabilityRowDto> = {},
): GitTraceabilityRowDto {
  return {
    app_id: APP_1_ID,
    app_name: 'API Gateway Prod',
    node_id: 'node-1',
    cluster_id: null,
    branch: 'main',
    auto_deploy: true,
    active_slot: 'green',
    git_provider_id: PROVIDER_1_ID,
    git_provider_name: 'Prod GitHub',
    provider_kind: GIT_PROVIDER_KIND.GITHUB,
    repo_full_name: 'acme/platform/api-gateway',
    latest_delivery_id: 'del-1',
    latest_delivery_commit_sha: 'abcdef1234567890abcdef1234567890abcdef12',
    latest_delivery_actor: 'alice-ops',
    latest_delivery_at: '2026-12-12T02:31:00Z',
    latest_release: {
      id: RELEASE_1_ID,
      status: 'succeeded',
      commit_sha: 'abcdef1234567890abcdef1234567890abcdef12',
      branch: 'main',
      target_slot: 'green',
      triggered_by: USER_A_ID,
      triggered_by_email: 'user-a@acme.local',
      started_at: '2026-12-12T02:31:15Z',
      finished_at: '2026-12-12T02:32:00Z',
    },
    recent_releases: [
      {
        id: RELEASE_1_ID,
        status: 'succeeded',
        commit_sha: 'abcdef1234567890abcdef1234567890abcdef12',
        branch: 'main',
        target_slot: 'green',
        triggered_by: USER_A_ID,
        triggered_by_email: 'user-a@acme.local',
        started_at: '2026-12-12T02:31:15Z',
        finished_at: '2026-12-12T02:32:00Z',
      },
      {
        id: 'rel-prev-2',
        status: 'succeeded',
        commit_sha: '1111222233334444555566667777888899990000',
        branch: 'main',
        target_slot: 'blue',
        triggered_by: USER_A_ID,
        triggered_by_email: 'user-a@acme.local',
        started_at: '2026-12-11T14:00:00Z',
        finished_at: '2026-12-11T14:01:00Z',
      },
    ],
    sync_state: GIT_TRACEABILITY_SYNC_STATE.IN_SYNC,
    ...overrides,
  };
}

describe('Stage 8 M8.2B — Dedicated /github Hub, Wire Contracts, RBAC & Traceability', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    clearAllSwrCache();
    localStorage.clear();
    sessionStorage.clear();
    document.body.innerHTML = '';
  });

  afterEach(() => {
    clearAllSwrCache();
    vi.restoreAllMocks();
    vi.useRealTimers();
    document.body.innerHTML = '';
  });

  it('Class 1: produces exact alphabetical canonical 4-Eyes JSON payloads with SHA-256 token digests and validates repo names', async () => {
    expect(ACTION_GIT_PROVIDER_MUTATE).toBe('git_provider.mutate');
    expect(ACTION_GIT_PROVIDER_DELETE).toBe('git_provider.delete');
    expect(formatApprovalActionLabel(ACTION_GIT_PROVIDER_MUTATE)).toBe('Mutate Git Provider / Webhook');
    expect(formatApprovalActionLabel(ACTION_GIT_PROVIDER_DELETE)).toBe('Delete Git Provider');

    const pat1Hash = await sha256Hex(SYNTHETIC_PAT_1);
    expect(pat1Hash).toMatch(/^[0-9a-f]{64}$/);
    expect(pat1Hash).not.toContain(SYNTHETIC_PAT_1);

    const createGh = await buildGitProviderCreateApprovalPayload({
      name: '  Prod GitHub  ',
      provider_kind: GIT_PROVIDER_KIND.GITHUB,
      api_base_url: '   ',
      auth_token: ` ${SYNTHETIC_PAT_1} `,
    });
    expect(Object.keys(createGh)).toEqual([
      'api_base_url',
      'auth_token_sha256',
      'name',
      'op',
      'provider_kind',
      'webhook_secret_sha256',
    ]);
    expect(canonicalJsonStringify(createGh)).toBe(
      JSON.stringify({
        api_base_url: DEFAULT_GITHUB_API_BASE_URL,
        auth_token_sha256: pat1Hash,
        name: 'Prod GitHub',
        op: 'create',
        provider_kind: 'github',
        webhook_secret_sha256: null,
      }),
    );
    expect(canonicalJsonStringify(createGh)).not.toContain(SYNTHETIC_PAT_1);

    const wh1Hash = await sha256Hex(SYNTHETIC_WH_SECRET_1);
    const createGl = await buildGitProviderCreateApprovalPayload({
      name: 'GitLab SaaS',
      provider_kind: GIT_PROVIDER_KIND.GITLAB,
      api_base_url: `${DEFAULT_GITLAB_API_BASE_URL}///`,
      auth_token: SYNTHETIC_PAT_1,
      webhook_secret: ` ${SYNTHETIC_WH_SECRET_1} `,
    });
    expect(createGl.api_base_url).toBe(DEFAULT_GITLAB_API_BASE_URL);
    expect(createGl.webhook_secret_sha256).toBe(wh1Hash);
    expect(canonicalJsonStringify(createGl)).not.toContain(SYNTHETIC_WH_SECRET_1);

    const updateNoToken = await buildGitProviderUpdateApprovalPayload({
      provider_id: PROVIDER_1_ID,
      provider_kind: GIT_PROVIDER_KIND.GITHUB,
      existing_name: 'Prod GitHub',
      existing_api_base_url: DEFAULT_GITHUB_API_BASE_URL,
      name: 'Prod GitHub Renamed',
      rotate_webhook_secret: false,
    });
    expect(Object.keys(updateNoToken)).toEqual([
      'api_base_url',
      'auth_token_sha256',
      'name',
      'op',
      'provider_id',
      'webhook_secret_rotated',
      'webhook_secret_sha256',
    ]);
    expect(updateNoToken.auth_token_sha256).toBeNull();
    expect(updateNoToken.webhook_secret_rotated).toBe(false);
    expect(updateNoToken.webhook_secret_sha256).toBeNull();

    const updateServerGeneratedRotate = await buildGitProviderUpdateApprovalPayload({
      provider_id: PROVIDER_1_ID,
      provider_kind: GIT_PROVIDER_KIND.GITHUB,
      existing_name: 'Prod GitHub',
      existing_api_base_url: DEFAULT_GITHUB_API_BASE_URL,
      rotate_webhook_secret: true,
    });
    expect(updateServerGeneratedRotate.webhook_secret_rotated).toBe(true);
    expect(updateServerGeneratedRotate.webhook_secret_sha256).toBeNull();

    const pat2Hash = await sha256Hex(SYNTHETIC_PAT_2);
    const wh2Hash = await sha256Hex(SYNTHETIC_WH_SECRET_2);
    const updateWithSecrets = await buildGitProviderUpdateApprovalPayload({
      provider_id: PROVIDER_1_ID,
      provider_kind: GIT_PROVIDER_KIND.GITEA,
      existing_name: 'Self Gitea',
      existing_api_base_url: 'https://git.example.com/api/v1/',
      api_base_url: 'https://git2.example.com/api/v1///',
      auth_token: SYNTHETIC_PAT_2,
      webhook_secret: SYNTHETIC_WH_SECRET_2,
    });
    expect(canonicalJsonStringify(updateWithSecrets)).toBe(
      JSON.stringify({
        api_base_url: 'https://git2.example.com/api/v1',
        auth_token_sha256: pat2Hash,
        name: 'Self Gitea',
        op: 'update',
        provider_id: PROVIDER_1_ID,
        webhook_secret_rotated: true,
        webhook_secret_sha256: wh2Hash,
      }),
    );
    expect(canonicalJsonStringify(updateWithSecrets)).not.toContain(SYNTHETIC_PAT_2);
    expect(canonicalJsonStringify(updateWithSecrets)).not.toContain(SYNTHETIC_WH_SECRET_2);

    // Custom webhook secret minimum length validation (16..=256)
    expect(MIN_GIT_WEBHOOK_SECRET_LEN).toBe(16);
    expect(validateOptionalWebhookSecret('')).toBeNull();
    expect(validateOptionalWebhookSecret('short-15-chars!')).not.toBeNull();
    expect(validateOptionalWebhookSecret(SYNTHETIC_WH_SECRET_1)).toBeNull();

    const delPayload = buildGitProviderDeleteApprovalPayload({
      provider_id: PROVIDER_1_ID,
      name: '  Prod GitHub ',
    });
    expect(Object.keys(delPayload)).toEqual(['name', 'op', 'provider_id']);
    expect(canonicalJsonStringify(delPayload)).toBe(
      JSON.stringify({ name: 'Prod GitHub', op: 'delete', provider_id: PROVIDER_1_ID }),
    );

    const hookDefault = buildGitWebhookRegisterApprovalPayload({
      provider_id: PROVIDER_1_ID,
      repo_full_name: ' acme/platform/api-gateway ',
    });
    expect(Object.keys(hookDefault)).toEqual([
      'active',
      'events',
      'op',
      'provider_id',
      'repo_full_name',
    ]);
    expect(hookDefault).toEqual({
      active: true,
      events: ['pull_request', 'push'],
      op: 'register_webhook',
      provider_id: PROVIDER_1_ID,
      repo_full_name: 'acme/platform/api-gateway',
    });

    const hookSorted = buildGitWebhookRegisterApprovalPayload({
      provider_id: PROVIDER_1_ID,
      repo_full_name: 'acme/api',
      events: ['Push', 'release', 'push', 'deployment', 'pull_request'],
      active: false,
    });
    expect(hookSorted.events).toEqual(['deployment', 'pull_request', 'push', 'release']);
    expect(hookSorted.active).toBe(false);

    // Repo full name validator: strictly 2 segments for github/gitea, 2..=6 for gitlab
    expect(validateRepoFullName('acme/api')).toBeNull();
    expect(validateRepoFullName('acme/api', GIT_PROVIDER_KIND.GITHUB)).toBeNull();
    expect(validateRepoFullName('acme/api', GIT_PROVIDER_KIND.GITEA)).toBeNull();
    expect(validateRepoFullName('acme/sub/api', GIT_PROVIDER_KIND.GITHUB)).not.toBeNull();
    expect(validateRepoFullName('acme/sub/api', GIT_PROVIDER_KIND.GITEA)).not.toBeNull();
    expect(validateRepoFullName('acme/sub/api', GIT_PROVIDER_KIND.GITLAB)).toBeNull();
    expect(validateRepoFullName('a/b/c/d/e/f.1-2_3', GIT_PROVIDER_KIND.GITLAB)).toBeNull();
    expect(validateRepoFullName('single')).not.toBeNull();
    expect(validateRepoFullName('a/b/c/d/e/f/g')).not.toBeNull();
    expect(validateRepoFullName('acme/../secret')).not.toBeNull();
    expect(validateRepoFullName('acme/app?x=1')).not.toBeNull();
    expect(validateRepoFullName('acme/app#frag')).not.toBeNull();
    expect(validateRepoFullName('acme/app%2f')).not.toBeNull();
    expect(validateRepoFullName('acme/app@main')).not.toBeNull();
    expect(validateRepoFullName('acme\\app')).not.toBeNull();
  });

  it('Class 1: expands CANONICAL_ROUTES to 14, renders offline Lucide Git icons, and enforces adaptive nav + router guards across Admin, User B, User A, and User C', async () => {
    expect(CANONICAL_ROUTES).toHaveLength(14);
    expect(CANONICAL_ROUTES).toEqual([
      '/login',
      '/',
      '/hosts',
      '/workloads',
      '/networking',
      '/databases',
      '/logs',
      '/github',
      '/cicd',
      '/automation',
      '/security',
      '/alerts',
      '/backups',
      '/settings',
    ]);
    expect(ROUTE_CAPABILITY_MAP['/github']).toEqual([CAPABILITY.GITHUB_MANAGE]);

    // Verify all 4 offline Git icons render synchronously without fetch
    const fetchSpy = vi.spyOn(globalThis, 'fetch');
    for (const iconName of ['git-branch', 'git-pull-request', 'git-commit', 'git-merge'] as const) {
      const iconWrap = mount(BaseIcon, { props: { name: iconName, size: 16 } });
      expect(iconWrap.find('svg').exists()).toBe(true);
      expect(iconWrap.findAll('svg path, svg circle, svg line').length).toBeGreaterThan(0);
      iconWrap.unmount();
    }
    expect(fetchSpy).not.toHaveBeenCalled();

    // User C (redis:read|write only): Sidebar & CommandPalette hide /github; router redirects /github -> /databases cleanly
    seedSession({ id: USER_C_ID, role: 'viewer', permissions: makeUserC() });
    const routerC = createAppRouter(createMemoryHistory());
    await routerC.push('/github');
    await routerC.isReady();
    expect(routerC.currentRoute.value.path).toBe('/databases');

    const sidebarC = mount(AppSidebar, { global: { plugins: [routerC, ui] } });
    expect(sidebarC.findAll('.sidebar-link').map((el) => el.attributes('href'))).not.toContain('/github');
    sidebarC.unmount();

    const paletteC = mount(CommandPaletteModal, {
      props: { open: true },
      global: { plugins: [routerC, ui] },
      attachTo: document.body,
    });
    await nextTick();
    expect(document.body.textContent).not.toContain('GitHub & GitOps');
    paletteC.unmount();

    // Legacy non-custom-policy member with explicit DENY on github:manage & deploy:read also redirected from /github -> '/'
    seedSession({
      id: USER_C_ID,
      role: 'operator',
      permissions: {
        workspace_id: WS_A,
        user_id: USER_C_ID,
        base_role: 'operator',
        is_superadmin: false,
        custom_policy_only: false,
        allowed_cluster_ids: null,
        allowed_namespaces: null,
        assigned_roles: [],
        effective_capabilities: [CAPABILITY.HOSTS_READ],
        grants: [
          {
            effect: GRANT_EFFECT.DENY,
            capability: CAPABILITY.GITHUB_MANAGE,
            resource_kind: RESOURCE_KIND.WILDCARD,
            resource_id: null,
          },
          {
            effect: GRANT_EFFECT.DENY,
            capability: CAPABILITY.DEPLOY_READ,
            resource_kind: RESOURCE_KIND.WILDCARD,
            resource_id: null,
          },
        ],
      },
    });
    const routerDenied = createAppRouter(createMemoryHistory());
    await routerDenied.push('/github');
    await routerDenied.isReady();
    expect(routerDenied.currentRoute.value.path).toBe('/');

    // MobileBottomBar highlights More when on /github
    seedSession({ id: ADMIN_ID, role: 'admin', governanceMode: 'team_four_eyes' });
    const routerAdmin = createAppRouter(createMemoryHistory());
    await routerAdmin.push('/github');
    await routerAdmin.isReady();
    expect(routerAdmin.currentRoute.value.path).toBe('/github');
    const mobileBar = mount(MobileBottomBar, { global: { plugins: [routerAdmin, ui] } });
    expect(mobileBar.find('button[aria-label="More navigation"]').classes()).toContain('is-active');
    mobileBar.unmount();
  });

  it('Class 1 & 2: User A (deploy:read only) opens /github to Deploy Traceability ONLY with ZERO /providers or /deliveries calls; User B gets 5 tabs & read-only traceability', async () => {
    const seenUrlsA: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      seenUrlsA.push(url);
      if (url.includes('/api/v1/git-hub/traceability')) {
        return jsonRes({
          data: { items: [makeSampleTraceabilityRow()], next_cursor: null },
          meta: { request_id: 'r-trace-a' },
        });
      }
      return jsonRes({ error: { code: 'FORBIDDEN', message: 'Forbidden', request_id: 'r-403' } }, 403);
    });

    // User A (deploy:read only)
    seedSession({ id: USER_A_ID, role: 'operator', permissions: makeUserA() });
    const routerA = createAppRouter(createMemoryHistory());
    await routerA.push('/github');
    await routerA.isReady();

    const wrapA = mount(GitHubHubView, { global: { plugins: [routerA, ui] } });
    await flushPromises();
    await nextTick();

    const tabLabelsA = wrapA.findAll('[role="tab"]').map((el) => el.text().trim());
    expect(tabLabelsA).toEqual(['Deploy Traceability']);
    expect(seenUrlsA.some((u) => u.includes('/api/v1/git-hub/traceability'))).toBe(true);
    expect(seenUrlsA.some((u) => u.includes('/api/v1/git-hub/providers'))).toBe(false);
    expect(seenUrlsA.some((u) => u.includes('/api/v1/git-hub/deliveries'))).toBe(false);
    expect(wrapA.text()).toContain('API Gateway Prod');
    expect(wrapA.text()).toContain('user-a@acme.local');
    wrapA.unmount();

    // User B (github:manage + deploy:read) sees all 5 tabs and strictly read-only traceability
    clearAllSwrCache();
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/git-hub/providers')) {
        return jsonRes({
          data: { items: [makeSampleProvider()], next_cursor: null },
          meta: { request_id: 'r-prov-b' },
        });
      }
      if (url.includes('/api/v1/git-hub/traceability')) {
        return jsonRes({
          data: { items: [makeSampleTraceabilityRow()], next_cursor: null },
          meta: { request_id: 'r-trace-b' },
        });
      }
      return jsonRes({ data: { items: [], next_cursor: null }, meta: { request_id: 'r-empty' } });
    });

    seedSession({ id: USER_B_ID, role: 'operator', permissions: makeUserB() });
    const routerB = createAppRouter(createMemoryHistory());
    await routerB.push('/github?tab=traceability');
    await routerB.isReady();

    const wrapB = mount(GitHubHubView, { global: { plugins: [routerB, ui] } });
    await flushPromises();
    await nextTick();

    const tabLabelsB = wrapB.findAll('[role="tab"]').map((el) => el.text().replace(/\s*\(\d+\)\s*$/, '').trim());
    expect(tabLabelsB).toEqual([
      'Providers',
      'Repositories',
      'Pull Requests',
      'Webhook Deliveries',
      'Deploy Traceability',
    ]);
    // Verify User B can inspect User A's commit deploy with ZERO deploy mutation buttons
    expect(wrapB.text()).toContain('API Gateway Prod');
    expect(wrapB.text()).toContain('In Sync');
    expect(wrapB.text()).toContain('user-a@acme.local');
    expect(wrapB.find('[data-testid="deploy-trigger-btn"]').exists()).toBe(false);
    expect(wrapB.find('[data-testid="deploy-delete-btn"]').exists()).toBe(false);
    expect(wrapB.find('[data-testid="deploy-env-btn"]').exists()).toBe(false);
    // Expand recent releases
    await wrapB.find('[data-testid="traceability-expand-btn"]').trigger('click');
    await nextTick();
    expect(wrapB.text()).toContain('1111222');
    wrapB.unmount();

    // github:manage-only user sees 4 tabs (hides Deploy Traceability) & ZERO /traceability calls
    clearAllSwrCache();
    const seenUrlsGhOnly: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      seenUrlsGhOnly.push(url);
      return jsonRes({ data: { items: [makeSampleProvider()], next_cursor: null }, meta: { request_id: 'r-gh' } });
    });
    seedSession({ id: USER_B_ID, role: 'operator', permissions: makeGitHubOnlyUser() });
    const routerGhOnly = createAppRouter(createMemoryHistory());
    await routerGhOnly.push('/github');
    await routerGhOnly.isReady();
    const wrapGhOnly = mount(GitHubHubView, { global: { plugins: [routerGhOnly, ui] } });
    await flushPromises();
    await nextTick();
    const labelsGhOnly = wrapGhOnly.findAll('[role="tab"]').map((el) => el.text().replace(/\s*\(\d+\)\s*$/, '').trim());
    expect(labelsGhOnly).toEqual(['Providers', 'Repositories', 'Pull Requests', 'Webhook Deliveries']);
    expect(seenUrlsGhOnly.some((u) => u.includes('/api/v1/git-hub/traceability'))).toBe(false);
    wrapGhOnly.unmount();
  });

  it('Class 2: Provider Create/Verify/Origin-Change/Rotate/Delete enforces 4-Eyes/Step-Up headers, one-time secret reveal, and PAT wipe on close', async () => {
    seedSession({ id: ADMIN_ID, role: 'admin', governanceMode: 'team_four_eyes' });
    const app = useAppStore();
    vi.spyOn(app, 'requestStepUp').mockResolvedValue('stepup-github-tok-1');

    let providers: GitProviderDto[] = [];
    const createdHeaders: { stepUp: string | null; approval: string | null; body: Record<string, unknown> }[] = [];
    const updatedCalls: { body: Record<string, unknown>; approval: string | null }[] = [];
    const deletedCalls: { url: string; approval: string | null }[] = [];
    let verifyCount = 0;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);

      if (url.includes('/api/v1/approvals') && method === 'GET') {
        return jsonRes({ data: [], meta: { request_id: 'r-apr-list' } });
      }
      if (url.includes('/api/v1/git-hub/traceability') && method === 'GET') {
        return jsonRes({ data: { items: [], next_cursor: null }, meta: { request_id: 'r-tr' } });
      }
      if (url.includes('/api/v1/git-hub/providers') && method === 'GET') {
        return jsonRes({ data: { items: providers, next_cursor: null }, meta: { request_id: 'r-p-list' } });
      }
      if (url.endsWith('/api/v1/git-hub/providers') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        if (!headers.get('X-Step-Up-Token')) {
          return jsonRes(
            {
              error: {
                code: 'STEP_UP_REQUIRED',
                message: 'Step-up required',
                request_id: 'r-su',
                details: { action: ACTION_GIT_PROVIDER_MUTATE },
              },
            },
            403,
          );
        }
        createdHeaders.push({
          stepUp: headers.get('X-Step-Up-Token'),
          approval: headers.get('X-Approval-Request-Id'),
          body,
        });
        const created = makeSampleProvider({
          name: String(body.name),
          provider_kind: body.provider_kind as GitProviderDto['provider_kind'],
          api_base_url: String(body.api_base_url || DEFAULT_GITHUB_API_BASE_URL),
          webhook_secret: SYNTHETIC_WH_SECRET_1,
        });
        providers = [created];
        return jsonRes({ data: created, meta: { request_id: 'r-p-create' } }, 201);
      }
      if (url.includes(`/api/v1/git-hub/providers/${PROVIDER_1_ID}/verify`) && method === 'POST') {
        verifyCount += 1;
        return jsonRes({
          data: {
            provider_id: PROVIDER_1_ID,
            reachable: true,
            account_login: 'acme-verified-bot',
            latency_ms: 42,
            verified_at: '2026-12-12T04:00:00Z',
            error: null,
          },
          meta: { request_id: 'r-verify' },
        });
      }
      if (url.endsWith(`/api/v1/git-hub/providers/${PROVIDER_1_ID}`) && method === 'PUT') {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        updatedCalls.push({ body, approval: headers.get('X-Approval-Request-Id') });
        const updated = makeSampleProvider({
          ...providers[0],
          api_base_url: String(body.api_base_url || providers[0].api_base_url),
          webhook_secret_key_version: 2,
          webhook_secret: SYNTHETIC_WH_SECRET_2,
        });
        providers = [updated];
        return jsonRes({ data: updated, meta: { request_id: 'r-p-upd' } });
      }
      if (url.endsWith(`/api/v1/git-hub/providers/${PROVIDER_1_ID}`) && method === 'DELETE') {
        deletedCalls.push({ url, approval: headers.get('X-Approval-Request-Id') });
        providers = [];
        return jsonRes({ data: { deleted: true, id: PROVIDER_1_ID }, meta: { request_id: 'r-p-del' } });
      }
      return jsonRes({ data: { items: [], next_cursor: null }, meta: { request_id: 'r-ok' } });
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/github?tab=providers');
    await router.isReady();

    const wrapper = mount(GitHubHubView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();
    await nextTick();

    // Open Create Provider modal
    await wrapper.find('[data-testid="add-git-provider-btn"]').trigger('click');
    await nextTick();

    const nameInput = document.body.querySelector<HTMLInputElement>('[data-testid="git-provider-name-input"]')!;
    nameInput.value = 'Prod GitHub';
    nameInput.dispatchEvent(new Event('input'));

    const patInput = document.body.querySelector<HTMLInputElement>('[data-testid="git-provider-token-input"]')!;
    expect(patInput.type).toBe('password');
    patInput.value = SYNTHETIC_PAT_1;
    patInput.dispatchEvent(new Event('input'));
    await flushPromises();
    await nextTick();

    // Enter 4-Eyes ticket UUID in advanced section
    const approvalInput = document.body.querySelector<HTMLInputElement>('[data-testid="git-provider-approval-input"]')!;
    approvalInput.value = APPROVAL_ID;
    approvalInput.dispatchEvent(new Event('input'));
    await nextTick();

    document.body.querySelector<HTMLFormElement>('[data-testid="git-provider-form"]')!.dispatchEvent(
      new Event('submit', { cancelable: true }),
    );
    await flushPromises();
    await nextTick();

    expect(createdHeaders).toHaveLength(1);
    expect(createdHeaders[0].stepUp).toBe('stepup-github-tok-1');
    expect(createdHeaders[0].approval).toBe(APPROVAL_ID);
    expect(createdHeaders[0].body.name).toBe('Prod GitHub');

    // One-time webhook_secret reveal banner visible
    const secretBanner = wrapper.find('[data-testid="git-webhook-secret-banner"]');
    expect(secretBanner.exists()).toBe(true);
    expect(secretBanner.text()).toContain(SYNTHETIC_WH_SECRET_1);
    expect(secretBanner.text()).toContain(`/api/v1/git-hub/webhooks/${WS_A}/${PROVIDER_1_ID}/ingest`);

    // Verify Connection
    await wrapper.find(`[data-testid="verify-provider-btn-${PROVIDER_1_ID}"]`).trigger('click');
    await flushPromises();
    await nextTick();
    expect(verifyCount).toBe(1);
    expect(wrapper.text()).toContain('acme-verified-bot');

    // Edit modal: confirm PAT wiped from prior create, test origin-change warning without PAT
    await wrapper.find(`[data-testid="edit-provider-btn-${PROVIDER_1_ID}"]`).trigger('click');
    await nextTick();
    const editPatInput = document.body.querySelector<HTMLInputElement>('[data-testid="git-provider-token-input"]')!;
    expect(editPatInput.value).toBe('');

    const urlInput = document.body.querySelector<HTMLInputElement>('[data-testid="git-provider-url-input"]')!;
    urlInput.value = 'https://github.enterprise.example.com/api/v3';
    urlInput.dispatchEvent(new Event('input'));
    await nextTick();

    const originWarn = document.body.querySelector('[data-testid="git-provider-origin-warning"]');
    expect(originWarn).not.toBeNull();
    const submitBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="git-provider-submit-btn"]')!;
    expect(submitBtn.disabled).toBe(true);

    // Supplying new PAT + rotate webhook secret unlocks submit
    editPatInput.value = SYNTHETIC_PAT_2;
    editPatInput.dispatchEvent(new Event('input'));
    const rotateCb = document.body.querySelector<HTMLInputElement>('[data-testid="git-provider-rotate-secret-cb"]')!;
    rotateCb.checked = true;
    rotateCb.dispatchEvent(new Event('change'));
    await flushPromises();
    await nextTick();
    expect(submitBtn.disabled).toBe(false);

    document.body.querySelector<HTMLFormElement>('[data-testid="git-provider-form"]')!.dispatchEvent(
      new Event('submit', { cancelable: true }),
    );
    await flushPromises();
    await nextTick();
    expect(updatedCalls).toHaveLength(1);
    expect(updatedCalls[0].body.rotate_webhook_secret).toBe(true);
    expect(wrapper.find('[data-testid="git-webhook-secret-banner"]').text()).toContain(SYNTHETIC_WH_SECRET_2);

    // Delete Provider with 4-Eyes
    await wrapper.find(`[data-testid="delete-provider-btn-${PROVIDER_1_ID}"]`).trigger('click');
    await nextTick();
    const delApr = document.body.querySelector<HTMLInputElement>('[data-testid="git-provider-delete-approval-input"]')!;
    delApr.value = APPROVAL_ID;
    delApr.dispatchEvent(new Event('input'));
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="git-provider-delete-confirm-btn"]')!.click();
    await flushPromises();
    await nextTick();
    expect(deletedCalls).toHaveLength(1);
    expect(deletedCalls[0].approval).toBe(APPROVAL_ID);

    wrapper.unmount();
  });

  it('Class 3: browses Repos/Branches/Commits/PRs, registers webhooks, paginates Deliveries via cursor, and aborts in-flight requests on workspace switch', async () => {
    seedSession({ id: ADMIN_ID, role: 'admin', governanceMode: 'solo_devops' });

    const seenWorkspaces: string[] = [];
    const capturedSignals: AbortSignal[] = [];
    const registerCalls: { url: string; body: Record<string, unknown> }[] = [];
    const pendingGate: { resolve?: (res: Response) => void } = {};
    let holdNextProviders = false;
    const seenPullStates: string[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);
      const ws = headers.get('X-Workspace-Id') ?? '';
      if (ws) seenWorkspaces.push(ws);
      if (init?.signal) capturedSignals.push(init.signal);

      if (url.includes('/api/v1/git-hub/providers') && method === 'GET' && !url.includes('/repos') && !url.includes('/branches') && !url.includes('/commits') && !url.includes('/pulls')) {
        if (holdNextProviders) {
          holdNextProviders = false;
          return new Promise<Response>((resolve) => {
            pendingGate.resolve = resolve;
          });
        }
        const item =
          ws === WS_B
            ? makeSampleProvider({ id: PROVIDER_2_ID, workspace_id: WS_B, name: 'Staging GitLab', provider_kind: GIT_PROVIDER_KIND.GITLAB })
            : makeSampleProvider({ provider_kind: GIT_PROVIDER_KIND.GITLAB });
        return Promise.resolve(jsonRes({ data: { items: [item], next_cursor: null }, meta: { request_id: 'r-p' } }));
      }
      if (url.includes('/repos') && method === 'GET') {
        return Promise.resolve(
          jsonRes({
            data: { items: [makeSampleRepo()], page: 1, per_page: 30, has_more: false },
            meta: { request_id: 'r-repos' },
          }),
        );
      }
      if (url.includes('/branches') && method === 'GET') {
        expect(url).toContain('repo=acme%2Fplatform%2Fapi-gateway');
        return Promise.resolve(
          jsonRes({
            data: { items: [makeSampleBranch()], page: 1, per_page: 30, has_more: false },
            meta: { request_id: 'r-br' },
          }),
        );
      }
      if (url.includes('/commits') && method === 'GET') {
        return Promise.resolve(
          jsonRes({
            data: { items: [makeSampleCommit()], page: 1, per_page: 30, has_more: false },
            meta: { request_id: 'r-cm' },
          }),
        );
      }
      if (url.includes('/pulls') && method === 'GET') {
        const stParam = new URL(url, 'http://localhost').searchParams.get('state') ?? '';
        seenPullStates.push(stParam);
        return Promise.resolve(
          jsonRes({
            data: { items: [makeSamplePr()], page: 1, per_page: 30, has_more: false },
            meta: { request_id: 'r-pr' },
          }),
        );
      }
      if (url.includes('/webhooks/register') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        registerCalls.push({ url, body });
        return Promise.resolve(
          jsonRes({
            data: {
              provider_id: PROVIDER_1_ID,
              repo_full_name: 'acme/platform/api-gateway',
              remote_hook_id: 'hook-9001',
              callback_url: `https://ops.example.com/api/v1/git-hub/webhooks/${WS_A}/${PROVIDER_1_ID}/ingest`,
              events: ['pull_request', 'push'],
              active: true,
              already_existed: false,
            },
            meta: { request_id: 'r-hook' },
          }),
        );
      }
      if (url.includes('/api/v1/git-hub/deliveries') && method === 'GET') {
        if (url.includes('cursor=cur-2')) {
          return Promise.resolve(
            jsonRes({
              data: {
                items: [
                  makeSampleDelivery({
                    id: 'del-2',
                    external_delivery_id: 'gh-deliv-002',
                    status: GIT_DELIVERY_STATUS.IGNORED,
                    signature_valid: false,
                  }),
                ],
                next_cursor: null,
              },
              meta: { request_id: 'r-del-2' },
            }),
          );
        }
        return Promise.resolve(
          jsonRes({
            data: { items: [makeSampleDelivery()], next_cursor: 'cur-2' },
            meta: { request_id: 'r-del-1' },
          }),
        );
      }
      if (url.includes('/api/v1/git-hub/traceability') && method === 'GET') {
        return Promise.resolve(
          jsonRes({ data: { items: [makeSampleTraceabilityRow()], next_cursor: null }, meta: { request_id: 'r-tr' } }),
        );
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-ok' } }));
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/github?tab=repositories');
    await router.isReady();

    const wrapper = mount(GitHubHubView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();
    await nextTick();

    // Repositories tab loads repo, opens Branch/Commit inspector
    expect(wrapper.text()).toContain('acme/platform/api-gateway');
    await wrapper.find('[data-testid="inspect-repo-btn"]').trigger('click');
    await flushPromises();
    await nextTick();
    expect(document.body.textContent).toContain('feat(deploy): tighten blue-green health probe');
    expect(document.body.textContent).toContain('abcdef1');
    // Close slide-over drawer
    document.body.querySelector<HTMLButtonElement>('button[aria-label="Close drawer"]')?.click();
    await nextTick();

    // Register Webhook flow
    await wrapper.find('[data-testid="register-webhook-btn"]').trigger('click');
    await nextTick();
    document.body.querySelector<HTMLFormElement>('[data-testid="register-webhook-form"]')!.dispatchEvent(
      new Event('submit', { cancelable: true }),
    );
    await flushPromises();
    await nextTick();
    expect(registerCalls).toHaveLength(1);
    expect(registerCalls[0].body).toEqual({
      repo_full_name: 'acme/platform/api-gateway',
      events: ['pull_request', 'push'],
      active: true,
    });
    expect(document.body.textContent).toContain('hook-9001');
    document.body.querySelector<HTMLButtonElement>('[data-testid="close-register-webhook-btn"]')?.click();
    await nextTick();

    // Switch to Pull Requests tab & test state filter
    await router.push('/github?tab=pulls');
    await flushPromises();
    await nextTick();
    expect(wrapper.text()).toContain('Harden webhook HMAC verification');
    expect(wrapper.text()).toContain('feat/hmac-verify');
    const prLink = wrapper.find('a[href="https://github.com/acme/platform/api-gateway/pull/42"]');
    expect(prLink.exists()).toBe(true);
    expect(prLink.attributes('rel')).toBe('noopener noreferrer');
    await wrapper.find(`[data-testid="git-pulls-state-${GIT_PR_STATE.MERGED}"]`).trigger('click');
    await flushPromises();
    expect(seenPullStates).toContain(GIT_PR_STATE.OPEN);
    expect(seenPullStates).toContain(GIT_PR_STATE.MERGED);

    // Switch to Webhook Deliveries tab + cursor pagination + sanitized JSON expand
    await router.push('/github?tab=deliveries');
    await flushPromises();
    await nextTick();
    expect(wrapper.text()).toContain('gh-deliv-001');
    await wrapper.find('[data-testid="delivery-expand-btn-del-1"]').trigger('click');
    await nextTick();
    expect(wrapper.text()).toContain('"commits_count": 2');

    await wrapper.find('[data-testid="deliveries-load-more-btn"]').trigger('click');
    await flushPromises();
    await nextTick();
    expect(wrapper.text()).toContain('gh-deliv-002');
    expect(wrapper.text()).toContain('Invalid');

    // Workspace switch aborts in-flight requests & fetches strictly for WS_B
    await router.push('/github?tab=providers');
    await flushPromises();
    clearAllSwrCache();
    holdNextProviders = true;
    await wrapper.find('[data-testid="github-refresh-btn"]').trigger('click');
    await nextTick();
    const pendingSignalsCount = capturedSignals.length;
    const latestPendingSignal = capturedSignals[pendingSignalsCount - 1];
    expect(latestPendingSignal.aborted).toBe(false);

    const auth = useAuthStore();
    auth.setWorkspaceId(WS_B);
    await flushPromises();
    await nextTick();
    expect(latestPendingSignal.aborted).toBe(true);
    expect(seenWorkspaces).toContain(WS_B);
    expect(wrapper.text()).toContain('Staging GitLab');

    // Cleanly settle held promise if still referenced
    pendingGate.resolve?.(jsonRes({ data: { items: [], next_cursor: null }, meta: { request_id: 'r-late' } }));
    wrapper.unmount();
  });

  it('Class 2 & 3: preserves modal drafts on 422/403 errors, auto-surfaces 4-Eyes on APPROVAL_REQUIRED, and blocks double-submit on Verify', async () => {
    seedSession({ id: ADMIN_ID, role: 'admin', governanceMode: 'solo_devops' });

    let verifyCalls = 0;
    const verifyGate: { resolve?: (res: Response) => void } = {};
    let createAttempt = 0;

    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.includes('/api/v1/approvals') && method === 'GET') {
        return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-apr' } }));
      }
      if (url.includes('/api/v1/git-hub/providers') && method === 'GET') {
        return Promise.resolve(
          jsonRes({ data: { items: [makeSampleProvider()], next_cursor: null }, meta: { request_id: 'r-p' } }),
        );
      }
      if (url.endsWith('/api/v1/git-hub/providers') && method === 'POST') {
        createAttempt += 1;
        if (createAttempt === 1) {
          return Promise.resolve(
            jsonRes(
              {
                error: {
                  code: 'UNPROCESSABLE_ENTITY',
                  message: 'Upstream API URL failed SSRF validation',
                  request_id: 'r-422',
                },
              },
              422,
            ),
          );
        }
        return Promise.resolve(
          jsonRes(
            {
              error: {
                code: 'APPROVAL_REQUIRED',
                message: '4-Eyes approval required via X-Approval-Request-Id',
                request_id: 'r-403-fe',
              },
            },
            403,
          ),
        );
      }
      if (url.includes(`/api/v1/git-hub/providers/${PROVIDER_1_ID}/verify`) && method === 'POST') {
        verifyCalls += 1;
        return new Promise<Response>((resolve) => {
          verifyGate.resolve = resolve;
        });
      }
      return Promise.resolve(jsonRes({ data: { items: [], next_cursor: null }, meta: { request_id: 'r-tr' } }));
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/github?tab=providers');
    await router.isReady();

    const wrapper = mount(GitHubHubView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();
    await nextTick();

    // Double-click Verify while in-flight -> strictly 1 network request
    const verifyBtn = wrapper.find(`[data-testid="verify-provider-btn-${PROVIDER_1_ID}"]`);
    await verifyBtn.trigger('click');
    await verifyBtn.trigger('click');
    expect(verifyCalls).toBe(1);
    verifyGate.resolve?.(
      jsonRes({
        data: {
          provider_id: PROVIDER_1_ID,
          reachable: true,
          account_login: 'acme-bot',
          latency_ms: 19,
          verified_at: '2026-12-12T04:10:00Z',
          error: null,
        },
        meta: { request_id: 'r-v' },
      }),
    );
    await flushPromises();

    // Open Create modal -> 422 preserves draft inputs -> 403 APPROVAL_REQUIRED surfaces FourEyesApprovalBar
    await wrapper.find('[data-testid="add-git-provider-btn"]').trigger('click');
    await nextTick();
    const nameInput = document.body.querySelector<HTMLInputElement>('[data-testid="git-provider-name-input"]')!;
    const patInput = document.body.querySelector<HTMLInputElement>('[data-testid="git-provider-token-input"]')!;
    nameInput.value = 'Draft Provider';
    nameInput.dispatchEvent(new Event('input'));
    patInput.value = SYNTHETIC_PAT_1;
    patInput.dispatchEvent(new Event('input'));
    await flushPromises();

    const form = document.body.querySelector<HTMLFormElement>('[data-testid="git-provider-form"]')!;
    form.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    await nextTick();

    expect(document.body.querySelector('[data-testid="git-provider-modal-error"]')?.textContent).toContain(
      'SSRF validation',
    );
    expect(nameInput.value).toBe('Draft Provider');
    expect(patInput.value).toBe(SYNTHETIC_PAT_1);

    // Second submit triggers 403 APPROVAL_REQUIRED -> surfaces 4-Eyes bar while preserving draft
    form.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    await nextTick();
    expect(document.body.querySelector('[data-testid="four-eyes-approval-bar"]')).not.toBeNull();
    expect(nameInput.value).toBe('Draft Provider');

    // Closing modal wipes sensitive PAT from DOM & memory
    document.body.querySelector<HTMLButtonElement>('button[aria-label="Close Git provider modal"]')?.click();
    await nextTick();
    await wrapper.find('[data-testid="add-git-provider-btn"]').trigger('click');
    await nextTick();
    const freshPatInput = document.body.querySelector<HTMLInputElement>('[data-testid="git-provider-token-input"]')!;
    expect(freshPatInput.value).toBe('');

    wrapper.unmount();
  });

  it('Class 1, 2 & 3 Regressions: ?search= wire param, nullable PR/Commit DTOs, XSS URL blocking, SWR tab persistence, unchecked rotate secret clear, and deployApps 4-Eyes parity', async () => {
    // (a) safeExternalHttpUrl blocks javascript: and data: URIs
    expect(safeExternalHttpUrl('javascript:alert(1)')).toBeNull();
    expect(safeExternalHttpUrl('data:text/html,<script>alert(1)</script>')).toBeNull();
    expect(safeExternalHttpUrl('https://github.com/acme/api')).toBe('https://github.com/acme/api');

    // (b) deployApps 4-Eyes parity with Rust deploy/spec.rs (git_provider_id, repo_full_name, clear_git_provider)
    const createSpecBase = {
      slug: 'api-gw',
      build_kind: DEPLOY_BUILD_KIND.DOCKERFILE,
      repo_url: 'https://github.com/acme/api-gw.git',
    };
    const createWithoutGit = buildDeployAppCreateApprovalPayload(createSpecBase);
    expect(createWithoutGit).not.toHaveProperty('git_provider_id');
    expect(createWithoutGit).not.toHaveProperty('repo_full_name');

    const createWithGit = buildDeployAppCreateApprovalPayload({
      ...createSpecBase,
      git_provider_id: PROVIDER_1_ID,
      repo_full_name: 'acme/api-gw',
    });
    expect(createWithGit.git_provider_id).toBe(PROVIDER_1_ID);
    expect(createWithGit.repo_full_name).toBe('acme/api-gw');

    const updateClearGit = buildDeployAppUpdateApprovalPayload(
      APP_1_ID,
      createSpecBase,
      { clear_git_provider: true },
    );
    expect(updateClearGit.clear_git_provider).toBe(true);
    expect(updateClearGit).not.toHaveProperty('git_provider_id');

    // (c) listGitRepos sends ?search= (NEVER ?q=)
    seedSession({ id: ADMIN_ID, role: 'admin', governanceMode: 'team_four_eyes' });
    const repoUrls: string[] = [];
    const putBodies: Record<string, unknown>[] = [];
    let providerListCall = 0;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.includes('/api/v1/approvals') && method === 'GET') {
        return jsonRes({ data: [], meta: { request_id: 'r-apr' } });
      }
      if (url.includes('/repos') && method === 'GET') {
        repoUrls.push(url);
        return jsonRes({
          data: { items: [makeSampleRepo()], page: 1, per_page: 30, has_more: false },
          meta: { request_id: 'r-repos' },
        });
      }
      if (url.includes('/branches') && method === 'GET') {
        return jsonRes({
          data: { items: [makeSampleBranch()], page: 1, per_page: 30, has_more: false },
          meta: { request_id: 'r-br' },
        });
      }
      if (url.includes('/commits') && method === 'GET') {
        return jsonRes({
          data: {
            items: [
              makeSampleCommit({
                author_name: null,
                author_login: null,
                html_url: 'javascript:alert(1)',
              }),
            ],
            page: 1,
            per_page: 30,
            has_more: false,
          },
          meta: { request_id: 'r-cm' },
        });
      }
      if (url.includes('/pulls') && method === 'GET') {
        return jsonRes({
          data: {
            items: [
              makeSamplePr({
                number: 99,
                title: 'PR with null sha and unsafe url',
                head_sha: null,
                html_url: 'javascript:alert(1)',
              }),
              makeSamplePr({
                number: 100,
                title: 'PR with null html_url',
                head_sha: null,
                html_url: null,
              }),
            ],
            page: 1,
            per_page: 30,
            has_more: false,
          },
          meta: { request_id: 'r-pr' },
        });
      }
      if (url.includes('/api/v1/git-hub/providers') && method === 'GET') {
        providerListCall += 1;
        const items =
          providerListCall === 1
            ? [makeSampleProvider()]
            : [makeSampleProvider(), makeSampleProvider({ id: PROVIDER_2_ID, name: 'Second GitLab' })];
        return jsonRes({ data: { items, next_cursor: null }, meta: { request_id: 'r-p' } });
      }
      if (url.endsWith(`/api/v1/git-hub/providers/${PROVIDER_1_ID}`) && method === 'PUT') {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        putBodies.push(body);
        return jsonRes({ data: makeSampleProvider(), meta: { request_id: 'r-upd' } });
      }
      return jsonRes({ data: { items: [], next_cursor: null }, meta: { request_id: 'r-ok' } });
    });

    await listGitRepos(PROVIDER_1_ID, { search: 'gateway', page: 1, per_page: 30 });
    expect(repoUrls.some((u) => u.includes('search=gateway') && !u.includes('q=gateway'))).toBe(true);

    // (d) Direct tab click + SWR count update does NOT snap back to Providers, and updates ?tab=
    const router = createAppRouter(createMemoryHistory());
    await router.push('/github');
    await router.isReady();
    const wrapper = mount(GitHubHubView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();
    await nextTick();

    // Unchecking Rotate Webhook Signing Secret clears hidden draft & sends rotate_webhook_secret: false (omits webhook_secret)
    await wrapper.find(`[data-testid="edit-provider-btn-${PROVIDER_1_ID}"]`).trigger('click');
    await nextTick();
    const urlInput = document.body.querySelector<HTMLInputElement>('[data-testid="git-provider-url-input"]')!;
    urlInput.value = 'https://other.example.com/api/v3';
    urlInput.dispatchEvent(new Event('input'));
    await flushPromises();
    await nextTick();
    // Doomed 4-Eyes request button disabled while originChangedWithoutNewToken is active
    const queueBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="git-provider-approval-request-btn"]')!;
    expect(queueBtn.disabled).toBe(true);

    // Restore original URL, toggle rotate ON, type custom secret, then toggle rotate OFF
    urlInput.value = DEFAULT_GITHUB_API_BASE_URL;
    urlInput.dispatchEvent(new Event('input'));
    const rotateCb = document.body.querySelector<HTMLInputElement>('[data-testid="git-provider-rotate-secret-cb"]')!;
    rotateCb.checked = true;
    rotateCb.dispatchEvent(new Event('change'));
    await nextTick();
    const secretInput = document.body.querySelector<HTMLInputElement>('[data-testid="git-provider-webhook-secret-input"]')!;
    // Short (<16 chars) custom webhook secret blocks submit & 4-Eyes request
    secretInput.value = 'too-short-15ch!';
    secretInput.dispatchEvent(new Event('input'));
    await flushPromises();
    await nextTick();
    expect(document.body.querySelector('[data-testid="git-provider-webhook-secret-error"]')).not.toBeNull();
    expect(document.body.querySelector<HTMLButtonElement>('[data-testid="git-provider-submit-btn"]')!.disabled).toBe(true);
    expect(document.body.querySelector<HTMLButtonElement>('[data-testid="git-provider-approval-request-btn"]')!.disabled).toBe(true);

    // Valid (>=16 chars) secret clears error, then toggling rotate OFF clears hidden draft
    secretInput.value = SYNTHETIC_WH_SECRET_2;
    secretInput.dispatchEvent(new Event('input'));
    await flushPromises();
    await nextTick();
    expect(document.body.querySelector('[data-testid="git-provider-webhook-secret-error"]')).toBeNull();
    rotateCb.checked = false;
    rotateCb.dispatchEvent(new Event('change'));
    await flushPromises();
    await nextTick();

    document.body.querySelector<HTMLFormElement>('[data-testid="git-provider-form"]')!.dispatchEvent(
      new Event('submit', { cancelable: true }),
    );
    await flushPromises();
    await nextTick();
    expect(putBodies).toHaveLength(1);
    expect(putBodies[0].rotate_webhook_secret).toBe(false);
    expect(putBodies[0]).not.toHaveProperty('webhook_secret');

    // Click Repositories tab button directly -> router query updates to ?tab=repositories
    const tabButtons = wrapper.findAll('[role="tab"]');
    const reposTabBtn = tabButtons.find((b) => b.text().includes('Repositories'))!;
    await reposTabBtn.trigger('click');
    await flushPromises();
    await nextTick();
    expect(router.currentRoute.value.query.tab).toBe('repositories');

    // Trigger SWR refresh returning 2 providers (count changes 1 -> 2): MUST stay on Repositories (zero snap-back!)
    await wrapper.find('[data-testid="github-refresh-btn"]').trigger('click');
    await flushPromises();
    await nextTick();
    expect(router.currentRoute.value.query.tab).toBe('repositories');
    expect(wrapper.find('[data-testid="git-repos-search-input"]').exists()).toBe(true);

    // Repo search input emits ?search= (never ?q=) and Commit inspector handles null author_name + blocks javascript: URL
    await wrapper.find('[data-testid="inspect-repo-btn"]').trigger('click');
    await flushPromises();
    await nextTick();
    expect(document.body.textContent).toContain('unknown');
    expect(document.body.querySelector('a[href^="javascript:"]')).toBeNull();
    document.body.querySelector<HTMLButtonElement>('button[aria-label="Close drawer"]')?.click();
    await nextTick();

    // Register Webhook modal closes cleanly on Escape
    await wrapper.find('[data-testid="register-webhook-btn"]').trigger('click');
    await nextTick();
    expect(document.body.querySelector('[data-testid="register-webhook-form"]')).not.toBeNull();
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
    await nextTick();
    expect(document.body.querySelector('[data-testid="register-webhook-form"]')).toBeNull();

    // Switch directly to Pull Requests tab -> renders head_sha: null & html_url: null without crash and blocks javascript: links
    const pullsTabBtn = wrapper.findAll('[role="tab"]').find((b) => b.text().includes('Pull Requests'))!;
    await pullsTabBtn.trigger('click');
    await flushPromises();
    await nextTick();
    expect(router.currentRoute.value.query.tab).toBe('pulls');
    expect(wrapper.text()).toContain('PR with null sha and unsafe url');
    expect(wrapper.text()).toContain('PR with null html_url');
    expect(wrapper.find('a[href^="javascript:"]').exists()).toBe(false);

    wrapper.unmount();
  });
});
