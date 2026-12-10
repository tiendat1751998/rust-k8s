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
  ACTION_HELM_INSTALL,
  ACTION_HELM_REPO_DELETE,
  ACTION_HELM_REPO_MUTATE,
  ACTION_HELM_UPGRADE,
  ACTION_HOST_DRAIN,
  ACTION_K8S_KUBE_SYSTEM_MUTATE,
  ACTION_K8S_SECRET_MUTATE,
  DRAIN_POD_DISPOSITION,
  HELM_DEPLOY_OP,
  HELM_RENDERER_KIND,
  HELM_REPO_AUTH_KIND,
  HELM_REPO_SYNC_STATUS,
  K8S_OPS_EXPLORER_KIND,
  K8S_WORKLOAD_KIND,
  SECRET_UPDATE_MODE,
  SECRET_VALUE_ENCODING,
  SECRET_WRITE_ENCODING,
  applyK8sResourceYaml,
  buildHelmDeployApprovalPayload,
  buildHelmRepoDeleteApprovalPayload,
  buildHelmRepoUpdateApprovalPayload,
  buildK8sNodeDrainApprovalPayload,
  buildK8sSecretDeleteApprovalPayload,
  buildK8sSecretRevealApprovalPayload,
  buildK8sSecretUpdateApprovalPayload,
  buildK8sYamlApplyApprovalPayload,
  computeSecretEntriesSha256,
  drainK8sNode,
  installHelmRelease,
  revealK8sSecret,
  updateK8sSecret,
  type HelmChartSummaryDto,
  type HelmRepoDto,
  type K8sNodeDrainResponse,
  type K8sWorkloadRevisionDto,
} from '@/api/k8sOps';
import type { K8sExplorerItemDto } from '@/api/workloads';
import type { ClusterSummaryDto } from '@/api/hosts';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore, type AuthUserProfile } from '@/stores/authStore';
import K8sLiveYamlDrawer from '@/components/workloads/K8sLiveYamlDrawer.vue';
import K8sSecretInspectorDrawer from '@/components/workloads/K8sSecretInspectorDrawer.vue';
import K8sRolloutDrawer from '@/components/workloads/K8sRolloutDrawer.vue';
import K8sNodeDrainModal from '@/components/workloads/K8sNodeDrainModal.vue';
import HelmReposPanel from '@/components/workloads/HelmReposPanel.vue';
import HelmChartDeployModal from '@/components/workloads/HelmChartDeployModal.vue';
import K8sResourceExplorerPanel from '@/components/workloads/K8sResourceExplorerPanel.vue';
import HelmReleasesTab from '@/components/workloads/HelmReleasesTab.vue';
import WorkloadsView from '@/views/WorkloadsView.vue';

const WS_ID = 'bbbbbbbb-1111-4222-8333-444444444401';
const WS_ID_B = 'bbbbbbbb-1111-4222-8333-444444444402';
const CLUSTER_ID = 'cccccccc-1111-4222-8333-444444444401';
const REPO_ID = 'dddddddd-1111-4222-8333-444444444401';
const APR_UUID = 'eeeeeeee-1111-4222-8333-444444444401';

const jsonRes = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });

function makeProfile(overrides: Partial<AuthUserProfile> = {}): AuthUserProfile {
  const role = overrides.role ?? 'admin';
  const governance_mode = overrides.governance_mode ?? 'solo_devops';
  const require_mfa = overrides.require_mfa ?? false;
  return {
    id: 'u-m4-admin',
    email: 'ops@example.com',
    display_name: 'K8s Admin',
    role,
    workspace_id: WS_ID,
    totp_enabled: overrides.totp_enabled ?? false,
    is_superadmin: false,
    governance_mode,
    active_admin_count: governance_mode === 'solo_devops' ? 1 : 2,
    require_mfa,
    workspaces: [
      {
        id: WS_ID,
        slug: 'prod',
        name: 'Prod Cluster',
        role,
        governance_mode,
        active_admin_count: governance_mode === 'solo_devops' ? 1 : 2,
        require_mfa,
      },
    ],
    ...overrides,
  };
}

function makeCluster(): ClusterSummaryDto {
  return {
    id: CLUSTER_ID,
    name: 'eks-prod-1',
    kind: 'kubernetes',
    status: 'healthy',
    api_endpoint: 'https://example.com/k8s',
    has_credentials: true,
    checked_at: '2026-12-10T00:00:00Z',
    last_error: null,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-10T00:00:00Z',
  };
}

function makeExplorerItem(overrides: Partial<K8sExplorerItemDto> = {}): K8sExplorerItemDto {
  return {
    cluster_id: CLUSTER_ID,
    kind: K8S_OPS_EXPLORER_KIND.DEPLOYMENT,
    namespace: 'apps',
    name: 'api-gateway',
    status: 'Ready',
    summary: '2/2 ready (2 available)',
    created_at: '2026-12-10T01:00:00Z',
    unschedulable: null,
    containers: ['api'],
    node_name: null,
    reason: null,
    message: null,
    event_type: null,
    count: null,
    involved_object: null,
    ...overrides,
  };
}

function makeHelmRepo(overrides: Partial<HelmRepoDto> = {}): HelmRepoDto {
  return {
    id: REPO_ID,
    workspace_id: WS_ID,
    name: 'bitnami-internal',
    url: 'https://charts.example.com/internal',
    auth_kind: HELM_REPO_AUTH_KIND.NONE,
    username: null,
    has_auth: false,
    auth_key_version: 1,
    has_ca_cert: false,
    last_synced_at: '2026-12-10T05:00:00Z',
    last_sync_status: HELM_REPO_SYNC_STATUS.OK,
    last_sync_error: null,
    charts_count: 2,
    index_etag: '"etag-1"',
    index_sha256: 'a'.repeat(64),
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-10T05:00:00Z',
    ...overrides,
  };
}

function makeHelmChart(overrides: Partial<HelmChartSummaryDto> = {}): HelmChartSummaryDto {
  return {
    name: 'nginx-ingress',
    latest_version: '1.2.3',
    app_version: '1.27.0',
    description: 'NGINX Ingress Controller',
    versions: [
      {
        version: '1.2.3',
        app_version: '1.27.0',
        description: 'NGINX Ingress Controller',
        created: '2026-12-09T00:00:00Z',
        digest: 'b'.repeat(64),
        urls: ['charts/nginx-ingress-1.2.3.tgz'],
      },
      {
        version: '1.2.2',
        app_version: '1.26.2',
        description: 'Previous release',
        created: '2026-12-01T00:00:00Z',
        digest: 'c'.repeat(64),
        urls: ['charts/nginx-ingress-1.2.2.tgz'],
      },
    ],
    ...overrides,
  };
}

describe('Stage 5 M4 Wave 4C — K8s & Helm Operations UI (Real-JSDOM 3-Class Matrix)', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    const auth = useAuthStore();
    auth.setSession('jwt-m4-solo', makeProfile());
  });

  afterEach(() => {
    vi.restoreAllMocks();
    document.body.innerHTML = '';
  });

  // =========================================================================
  // CLASS 1: Contracts & Happy Paths
  // =========================================================================
  it('Class 1: k8sOps API strips SOLO_DIRECT_CONFIRMATION_TOKEN and builds canonical secret-free 4-Eyes payloads', async () => {
    const captured: { url: string; method: string; headers: Headers; body: string | null }[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      captured.push({
        url: String(input),
        method: init?.method ?? 'GET',
        headers: new Headers(init?.headers),
        body: typeof init?.body === 'string' ? init.body : null,
      });
      return jsonRes({ data: { ok: true }, meta: { request_id: 'req-1' } });
    });

    await applyK8sResourceYaml(
      K8S_OPS_EXPLORER_KIND.CONFIGMAP,
      'kube-system',
      'coredns',
      { yaml: 'apiVersion: v1\nkind: ConfigMap\n', expected_resource_version: '42', cluster_id: CLUSTER_ID },
      SOLO_DIRECT_CONFIRMATION_TOKEN,
    );
    await revealK8sSecret('apps', 'db-creds', { cluster_id: CLUSTER_ID }, SOLO_DIRECT_CONFIRMATION_TOKEN);
    await updateK8sSecret(
      'apps',
      'db-creds',
      {
        cluster_id: CLUSTER_ID,
        expected_resource_version: '7',
        mode: SECRET_UPDATE_MODE.MERGE,
        entries: [{ key: 'API_KEY', encoding: SECRET_WRITE_ENCODING.UTF8, value: ['sec_', 'val_', '123'].join('') }],
        remove_keys: [],
      },
      SOLO_DIRECT_CONFIRMATION_TOKEN,
    );
    await drainK8sNode(
      'worker-01',
      { cluster_id: CLUSTER_ID, dry_run: false, timeout_secs: 90 },
      SOLO_DIRECT_CONFIRMATION_TOKEN,
    );
    await installHelmRelease(
      { name: 'demo', namespace: 'apps', rendered_manifest: 'apiVersion: v1\nkind: ConfigMap\n' },
      SOLO_DIRECT_CONFIRMATION_TOKEN,
    );

    expect(captured.length).toBe(5);
    for (const req of captured) {
      expect(req.headers.has('X-Step-Up-Token')).toBe(false);
      expect(req.headers.get('X-Workspace-Id')).toBe(WS_ID);
    }

    const secretSentinel = ['plain_', 'tok_', '987654'].join('');
    const entriesSha = await computeSecretEntriesSha256(
      SECRET_UPDATE_MODE.MERGE,
      [{ key: 'TOKEN', encoding: SECRET_WRITE_ENCODING.UTF8, value: secretSentinel }],
      ['OLD_KEY'],
    );
    expect(entriesSha).toMatch(/^[0-9a-f]{64}$/);

    const secUpdatePayload = await buildK8sSecretUpdateApprovalPayload({
      clusterId: CLUSTER_ID,
      namespace: 'apps',
      name: 'db-creds',
      secretType: 'Opaque',
      mode: SECRET_UPDATE_MODE.MERGE,
      expectedResourceVersion: '7',
      entries: [{ key: 'TOKEN', encoding: SECRET_WRITE_ENCODING.UTF8, value: secretSentinel }],
      finalKeyNames: ['EXISTING', 'TOKEN'],
      removeKeys: ['OLD_KEY'],
    });
    expect(JSON.stringify(secUpdatePayload)).not.toContain(secretSentinel);
    expect(secUpdatePayload.entries_sha256).toBe(entriesSha);
    expect(secUpdatePayload.key_names).toEqual(['EXISTING', 'TOKEN']);

    const yamlPayload = await buildK8sYamlApplyApprovalPayload({
      clusterId: CLUSTER_ID,
      kind: K8S_OPS_EXPLORER_KIND.CONFIGMAP,
      namespace: 'kube-system',
      name: 'coredns',
      expectedResourceVersion: '42',
      yaml: 'apiVersion: v1\nkind: ConfigMap\n',
    });
    expect(yamlPayload.action).toBe('apply_yaml');
    expect(yamlPayload.kind).toBe('config_map');
    expect(String(yamlPayload.yaml_sha256)).toMatch(/^[0-9a-f]{64}$/);

    const drainPayload = buildK8sNodeDrainApprovalPayload({
      clusterId: CLUSTER_ID,
      nodeName: 'worker-01',
      ignoreEmptyDir: true,
      forceDeleteStandalone: false,
      gracePeriodSecs: 30,
      timeoutSecs: 120,
    });
    expect(drainPayload).toEqual({
      action: 'drain',
      cluster_id: CLUSTER_ID,
      node: 'worker-01',
      ignore_empty_dir: true,
      force_delete_standalone: false,
      grace_period_secs: 30,
      timeout_secs: 120,
    });

    const repoUpdPayload = await buildHelmRepoUpdateApprovalPayload({
      repoId: REPO_ID,
      name: 'bitnami-internal',
      url: 'https://charts.example.com/internal/',
      authKind: HELM_REPO_AUTH_KIND.BEARER,
      username: null,
      secret: secretSentinel,
      hasCaCert: false,
      caCertPem: null,
    });
    expect(JSON.stringify(repoUpdPayload)).not.toContain(secretSentinel);
    expect(repoUpdPayload.url).toBe('https://charts.example.com/internal');
    expect(repoUpdPayload.secret_changed).toBe(true);
    expect(String(repoUpdPayload.secret_sha256)).toMatch(/^[0-9a-f]{64}$/);

    expect(buildHelmRepoDeleteApprovalPayload(REPO_ID)).toEqual({ repo_id: REPO_ID });
    expect(
      buildK8sSecretRevealApprovalPayload({
        clusterId: CLUSTER_ID,
        namespace: 'kube-system',
        name: 'sa-tok',
        secretType: 'kubernetes.io/service-account-token',
      }),
    ).toEqual({
      action: 'reveal_secret',
      cluster_id: CLUSTER_ID,
      namespace: 'kube-system',
      name: 'sa-tok',
      secret_type: 'kubernetes.io/service-account-token',
    });
    expect(
      buildK8sSecretDeleteApprovalPayload({
        clusterId: CLUSTER_ID,
        namespace: 'apps',
        name: 'db-creds',
        secretType: 'Opaque',
      }),
    ).toEqual({
      action: 'delete',
      cluster_id: CLUSTER_ID,
      kind: 'secret',
      namespace: 'apps',
      name: 'db-creds',
      secret_type: 'Opaque',
    });

    const helmDeployPayload = await buildHelmDeployApprovalPayload({
      clusterId: CLUSTER_ID,
      namespace: 'apps',
      name: 'web',
      op: HELM_DEPLOY_OP.INSTALL,
      chart: 'nginx-ingress',
      version: '1.2.3',
      rawManifest: 'apiVersion: v1\nkind: ConfigMap\n',
      valuesYaml: 'replicaCount: 2\n',
    });
    expect(helmDeployPayload.op).toBe('install');
    expect(String(helmDeployPayload.manifest_sha256)).toMatch(/^[0-9a-f]{64}$/);
    expect(String(helmDeployPayload.values_sha256)).toMatch(/^[0-9a-f]{64}$/);
  });

  it('Class 1: K8sLiveYamlDrawer loads live YAML, runs Dry-Run unified diff, and applies with CAS resourceVersion', async () => {
    const calls: { url: string; method: string; body: Record<string, unknown> | null; headers: Headers }[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const body = typeof init?.body === 'string' ? (JSON.parse(init.body) as Record<string, unknown>) : null;
      calls.push({ url, method, body, headers: new Headers(init?.headers) });
      if (url.endsWith('/yaml') || url.includes('/yaml?')) {
        return jsonRes({
          data: {
            yaml: 'apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: app-cfg\n  namespace: apps\ndata:\n  LOG_LEVEL: info\n',
            resource_version: '101',
            uid: 'uid-cm-1',
            masked: false,
          },
          meta: { request_id: 'r-get' },
        });
      }
      if (url.includes('/dry-run-diff')) {
        return jsonRes({
          data: {
            before_yaml: 'data:\n  LOG_LEVEL: info\n',
            after_yaml: 'data:\n  LOG_LEVEL: debug\n',
            unified_diff: '--- a/config_map/apps/app-cfg\n+++ b/config_map/apps/app-cfg\n@@ -1,2 +1,2 @@\n data:\n-  LOG_LEVEL: info\n+  LOG_LEVEL: debug\n',
            changed: true,
            live_resource_version: '101',
            stale: false,
            has_privileged_scope: false,
          },
          meta: { request_id: 'r-diff' },
        });
      }
      if (url.includes('/apply')) {
        return jsonRes({
          data: {
            applied: true,
            cluster_id: CLUSTER_ID,
            kind: 'config_map',
            namespace: 'apps',
            name: 'app-cfg',
            resource_version: '102',
            action: 'applied',
          },
          meta: { request_id: 'r-apply' },
        });
      }
      return jsonRes({ data: {} });
    });

    const wrapper = mount(K8sLiveYamlDrawer, {
      props: {
        open: true,
        target: makeExplorerItem({ kind: K8S_OPS_EXPLORER_KIND.CONFIGMAP, namespace: 'apps', name: 'app-cfg' }),
        clusterId: CLUSTER_ID,
        isAdmin: true,
        isOperatorOrHigher: true,
        requireFourEyes: false,
      },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await flushPromises();

    expect(wrapper.find('[data-testid="k8s-yaml-rv-badge"]').text()).toContain('101');
    const ta = wrapper.find('[data-testid="k8s-yaml-textarea"]');
    await ta.setValue(
      'apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: app-cfg\n  namespace: apps\ndata:\n  LOG_LEVEL: debug\n',
    );
    await wrapper.find('[data-testid="k8s-yaml-diff-btn"]').trigger('click');
    await flushPromises();

    expect(wrapper.find('[data-testid="k8s-yaml-diff-view"]').exists()).toBe(true);
    expect(wrapper.text()).toContain('+  LOG_LEVEL: debug');

    await wrapper.find('[data-testid="k8s-yaml-apply-btn"]').trigger('click');
    await flushPromises();

    const applyCall = calls.find((c) => c.url.includes('/config_map/apps/app-cfg/apply'));
    expect(applyCall?.body?.expected_resource_version).toBe('101');
    expect(applyCall?.headers.has('X-Step-Up-Token')).toBe(false);
    expect(wrapper.emitted('applied')?.length).toBe(1);
    wrapper.unmount();
  });

  it('Class 1 & 2: K8sSecretInspectorDrawer stays metadata-only on mount, reveals UTF-8/binary on demand, saves CAS PUT, handles 409, blocks helm secret, and wipes state on close/unmount', async () => {
    const dynSecret = ['dyn_', 'pwd_', '778899'].join('');
    const dynUpdated = ['upd_', 'pwd_', '112233'].join('');
    const calls: { url: string; method: string; body: Record<string, unknown> | null; headers: Headers }[] = [];
    let putShouldConflict = true;

    const app = useAppStore();
    vi.spyOn(app, 'requestStepUp').mockResolvedValue(SOLO_DIRECT_CONFIRMATION_TOKEN);

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const body = typeof init?.body === 'string' ? (JSON.parse(init.body) as Record<string, unknown>) : null;
      calls.push({ url, method, body, headers: new Headers(init?.headers) });
      if (method === 'GET' && url.includes('/api/v1/workloads/k8s/secrets')) {
        return jsonRes({
          data: {
            cluster_id: CLUSTER_ID,
            items: [
              {
                name: 'db-creds',
                namespace: 'apps',
                secret_type: 'Opaque',
                key_names: ['DB_PASS', 'TLS_DER'],
                keys_count: 2,
                resource_version: '55',
                immutable: false,
                managed_by_helm: false,
                created_at: '2026-12-10T01:00:00Z',
              },
            ],
          },
          meta: { request_id: 'r-sec-list' },
        });
      }
      if (method === 'POST' && url.includes('/secrets/apps/db-creds/reveal')) {
        return jsonRes({
          data: {
            name: 'db-creds',
            namespace: 'apps',
            secret_type: 'Opaque',
            resource_version: '55',
            immutable: false,
            entries: [
              { key: 'DB_PASS', encoding: SECRET_VALUE_ENCODING.UTF8, value: dynSecret, size_bytes: dynSecret.length },
              { key: 'TLS_DER', encoding: SECRET_VALUE_ENCODING.BASE64_BINARY, value: 'AQIDBA==', size_bytes: 4 },
            ],
          },
          meta: { request_id: 'r-reveal' },
        });
      }
      if (method === 'PUT' && url.includes('/secrets/apps/db-creds')) {
        if (putShouldConflict) {
          putShouldConflict = false;
          return jsonRes(
            { error: { code: 'CONFLICT', message: 'Secret resourceVersion conflict: expected 55, live is 56', request_id: 'r-409' } },
            409,
          );
        }
        return jsonRes({
          data: {
            updated: true,
            cluster_id: CLUSTER_ID,
            namespace: 'apps',
            name: 'db-creds',
            resource_version: '57',
            keys_count: 2,
            key_names: ['DB_PASS', 'TLS_DER'],
          },
          meta: { request_id: 'r-put-ok' },
        });
      }
      return jsonRes({ data: {} });
    });

    const wrapper = mount(K8sSecretInspectorDrawer, {
      props: {
        open: true,
        target: makeExplorerItem({
          kind: K8S_OPS_EXPLORER_KIND.SECRET,
          namespace: 'apps',
          name: 'db-creds',
          summary: 'type=Opaque, 2 key(s)',
        }),
        clusterId: CLUSTER_ID,
        isAdmin: true,
        isOperatorOrHigher: true,
        requireFourEyes: false,
      },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await flushPromises();

    // NEVER calls /reveal on mount!
    expect(calls.some((c) => c.url.includes('/reveal'))).toBe(false);
    expect(wrapper.text()).toContain('DB_PASS');
    expect(wrapper.text()).not.toContain(dynSecret);

    // Explicit Reveal
    await wrapper.find('[data-testid="k8s-secret-reveal-btn"]').trigger('click');
    await flushPromises();

    const revealCall = calls.find((c) => c.url.includes('/reveal'));
    expect(revealCall?.method).toBe('POST');
    expect(revealCall?.headers.has('X-Step-Up-Token')).toBe(false);
    expect(wrapper.find('[data-testid="k8s-secret-enc-0"]').text()).toContain('UTF-8');
    expect(wrapper.find('[data-testid="k8s-secret-enc-1"]').text()).toContain('Base64');

    const valInput0 = wrapper.find('[data-testid="k8s-secret-val-0"]');
    expect(valInput0.attributes('type')).toBe('password');
    expect(valInput0.attributes('autocomplete')).toBe('off');
    await valInput0.setValue(dynUpdated);

    // First Save hits 409 Conflict -> preserves draft & shows reload banner
    await wrapper.find('[data-testid="k8s-secret-save-btn"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="k8s-secret-conflict-banner"]').exists()).toBe(true);
    expect((wrapper.find('[data-testid="k8s-secret-val-0"]').element as HTMLInputElement).value).toBe(dynUpdated);

    // Second Save succeeds
    await wrapper.find('[data-testid="k8s-secret-save-btn"]').trigger('click');
    await flushPromises();
    expect(wrapper.emitted('updated')?.length).toBe(1);

    // Close drawer -> MUST wipe all revealed plaintext immediately
    await wrapper.setProps({ open: false });
    await nextTick();
    expect(wrapper.html()).not.toContain(dynUpdated);
    expect(wrapper.html()).not.toContain(dynSecret);
    wrapper.unmount();

    // Helm release Secret MUST be blocked from reveal/edit
    const helmSec = mount(K8sSecretInspectorDrawer, {
      props: {
        open: true,
        target: makeExplorerItem({
          kind: K8S_OPS_EXPLORER_KIND.SECRET,
          namespace: 'apps',
          name: 'sh.helm.release.v1.demo.v1',
          summary: 'type=helm.sh/release.v1, 1 key(s)',
        }),
        clusterId: CLUSTER_ID,
        isAdmin: true,
        isOperatorOrHigher: true,
        requireFourEyes: false,
      },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await flushPromises();
    expect(helmSec.find('[data-testid="k8s-secret-helm-blocked"]').exists()).toBe(true);
    expect(helmSec.find('[data-testid="k8s-secret-reveal-btn"]').exists()).toBe(false);
    helmSec.unmount();
  });

  it('Class 1: K8sRolloutDrawer supports Scale, Restart, Revision History & Rollback; Explorer triggers CronJob inline', async () => {
    const calls: { url: string; method: string; body: Record<string, unknown> | null }[] = [];
    const revisions: K8sWorkloadRevisionDto[] = [
      {
        revision: 3,
        resource_name: 'api-gateway-7b8c9',
        images: ['ghcr.io/org/api:v3'],
        change_cause: 'release v3',
        created_at: '2026-12-10T04:00:00Z',
        replicas: 2,
        is_current: true,
      },
      {
        revision: 2,
        resource_name: 'api-gateway-5a4b3',
        images: ['ghcr.io/org/api:v2'],
        change_cause: 'release v2',
        created_at: '2026-12-09T04:00:00Z',
        replicas: 0,
        is_current: false,
      },
    ];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const body = typeof init?.body === 'string' ? (JSON.parse(init.body) as Record<string, unknown>) : null;
      calls.push({ url, method, body });
      if (url.includes('/revisions')) {
        return jsonRes({
          data: { cluster_id: CLUSTER_ID, kind: K8S_WORKLOAD_KIND.DEPLOYMENT, namespace: 'apps', name: 'api-gateway', revisions },
          meta: { request_id: 'r-rev' },
        });
      }
      if (url.includes('/scale')) {
        return jsonRes({ data: { scaled: true, kind: 'deployment', namespace: 'apps', name: 'api-gateway', replicas: 4 }, meta: { request_id: 'r-sc' } });
      }
      if (url.includes('/restart')) {
        return jsonRes({ data: { restarted: true, kind: 'deployment', namespace: 'apps', name: 'api-gateway', restarted_at: '2026-12-10T06:00:00Z' }, meta: { request_id: 'r-rs' } });
      }
      if (url.includes('/rollback')) {
        return jsonRes({ data: { rolled_back: true, kind: 'deployment', namespace: 'apps', name: 'api-gateway', revision: 2 }, meta: { request_id: 'r-rb' } });
      }
      if (url.includes('/cronjobs/apps/nightly-etl/trigger')) {
        return jsonRes({ data: { job_name: 'nightly-etl-manual-1796880000', namespace: 'apps', cronjob_name: 'nightly-etl', uid: 'uid-j1' }, meta: { request_id: 'r-cj' } }, 201);
      }
      if (url.includes('/api/v1/workloads/k8s/resources')) {
        return jsonRes({
          data: {
            cluster_id: CLUSTER_ID,
            kind: 'cron_job',
            items: [
              makeExplorerItem({
                kind: K8S_OPS_EXPLORER_KIND.CRONJOB,
                namespace: 'apps',
                name: 'nightly-etl',
                status: 'Active',
                summary: 'schedule=0 2 * * *, active=0',
              }),
            ],
          },
          meta: { request_id: 'r-exp' },
        });
      }
      return jsonRes({ data: {} });
    });

    const rollout = mount(K8sRolloutDrawer, {
      props: {
        open: true,
        target: makeExplorerItem({ kind: K8S_OPS_EXPLORER_KIND.DEPLOYMENT, namespace: 'apps', name: 'api-gateway' }),
        clusterId: CLUSTER_ID,
        isAdmin: true,
        isOperatorOrHigher: true,
        requireFourEyes: false,
      },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await flushPromises();

    expect(rollout.text()).toContain('ghcr.io/org/api:v3');
    expect(rollout.text()).toContain('Current');

    await rollout.find('[data-testid="k8s-rollout-replicas-input"]').setValue('4');
    await rollout.find('[data-testid="k8s-rollout-scale-btn"]').trigger('click');
    await flushPromises();
    expect(calls.find((c) => c.url.includes('/scale'))?.body?.replicas).toBe(4);

    await rollout.find('[data-testid="k8s-rollout-restart-btn"]').trigger('click');
    await flushPromises();
    expect(calls.some((c) => c.url.includes('/restart'))).toBe(true);

    await rollout.find('[data-testid="k8s-rollout-rollback-btn-2"]').trigger('click');
    await flushPromises();
    expect(calls.find((c) => c.url.includes('/rollback'))?.body?.revision).toBe(2);
    rollout.unmount();

    // Explorer CronJob Trigger Now + 14 kinds (incl. Secret)
    const explorer = mount(K8sResourceExplorerPanel, {
      props: {
        clusterId: CLUSTER_ID,
        namespace: 'all',
        search: '',
        isAdmin: true,
        isOperatorOrHigher: true,
        requireFourEyes: false,
        workspaceId: WS_ID,
      },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await flushPromises();
    expect(explorer.findAll('[data-testid^="k8s-kind-pill-"]').length).toBe(14);
    expect(explorer.find('[data-testid="k8s-kind-pill-secret"]').exists()).toBe(true);

    await explorer.find('[data-testid="k8s-kind-pill-cronjob"]').trigger('click');
    await flushPromises();
    await explorer.find('[data-testid="k8s-cronjob-trigger-btn-apps-nightly-etl"]').trigger('click');
    await flushPromises();
    const notices = explorer.emitted('notice') ?? [];
    expect(notices.some((n) => String(n[0]).includes('nightly-etl-manual-1796880000'))).toBe(true);
    explorer.unmount();
  });

  it('Class 1 & 2: K8sNodeDrainModal previews Dry-Run plan, enforces Team 4-Eyes + Step-Up, and surfaces 409 active-drain conflict', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-team', makeProfile({ governance_mode: 'team_four_eyes', totp_enabled: true }));
    const app = useAppStore();
    vi.spyOn(app, 'requestStepUp').mockResolvedValue('totp-drain-tok');

    const calls: { url: string; method: string; body: Record<string, unknown> | null; headers: Headers }[] = [];
    let execAttempt = 0;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const body = typeof init?.body === 'string' ? (JSON.parse(init.body) as Record<string, unknown>) : null;
      calls.push({ url, method, body, headers: new Headers(init?.headers) });
      if (url.includes('/api/v1/approvals')) {
        return jsonRes({ data: [], meta: { request_id: 'r-apr' } });
      }
      if (url.includes('/nodes/worker-02/drain')) {
        if (body?.dry_run === true) {
          const preview: K8sNodeDrainResponse = {
            node_name: 'worker-02',
            dry_run: true,
            cordoned: false,
            evicted_count: 0,
            skipped_count: 1,
            pdb_blocked_count: 0,
            failed_count: 0,
            timed_out: false,
            pods: [
              { namespace: 'apps', name: 'web-1', disposition: DRAIN_POD_DISPOSITION.EVICT, reason: null, attempts: 0 },
              { namespace: 'kube-system', name: 'kube-proxy-x', disposition: DRAIN_POD_DISPOSITION.SKIP_DAEMONSET, reason: 'DaemonSet-managed pod', attempts: 0 },
              { namespace: 'apps', name: 'cache-0', disposition: DRAIN_POD_DISPOSITION.BLOCKED_EMPTY_DIR, reason: 'uses emptyDir', attempts: 0 },
            ],
          };
          return jsonRes({ data: preview, meta: { request_id: 'r-dry' } });
        }
        execAttempt += 1;
        if (execAttempt === 1) {
          return jsonRes(
            { error: { code: 'CONFLICT', message: "Kubernetes node 'worker-02' drain is already in progress", request_id: 'r-409' } },
            409,
          );
        }
        const executed: K8sNodeDrainResponse = {
          node_name: 'worker-02',
          dry_run: false,
          cordoned: true,
          evicted_count: 2,
          skipped_count: 1,
          pdb_blocked_count: 0,
          failed_count: 0,
          timed_out: false,
          pods: [
            { namespace: 'apps', name: 'web-1', disposition: DRAIN_POD_DISPOSITION.EVICTED, reason: null, attempts: 1 },
          ],
        };
        return jsonRes({ data: executed, meta: { request_id: 'r-exec' } });
      }
      return jsonRes({ data: {} });
    });

    const modal = mount(K8sNodeDrainModal, {
      props: {
        open: true,
        node: makeExplorerItem({ kind: K8S_OPS_EXPLORER_KIND.NODE, namespace: null, name: 'worker-02', unschedulable: false }),
        clusterId: CLUSTER_ID,
        requireFourEyes: true,
      },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await flushPromises();

    // Preview Dry-Run
    await modal.find('[data-testid="k8s-drain-preview-btn"]').trigger('click');
    await flushPromises();
    expect(modal.text()).toContain('web-1');
    expect(modal.text()).toContain('blocked_empty_dir');
    expect(modal.find('[data-testid="four-eyes-approval-bar"]').exists()).toBe(true);

    // Enable ignore_empty_dir & enter 4-Eyes ticket
    await modal.find('[data-testid="k8s-drain-ignore-emptydir"]').setValue(true);
    await modal.find('[data-testid="k8s-drain-approval-input"]').setValue(APR_UUID);

    // First Execute hits 409 active drain conflict
    await modal.find('[data-testid="k8s-drain-execute-btn"]').trigger('click');
    await flushPromises();
    expect(modal.find('[data-testid="k8s-drain-conflict-banner"]').exists()).toBe(true);

    // Second Execute succeeds with exact Step-Up & 4-Eyes headers
    await modal.find('[data-testid="k8s-drain-execute-btn"]').trigger('click');
    await flushPromises();
    const drainExecCall = calls.filter((c) => c.url.includes('/drain') && c.body?.dry_run === false).at(-1);
    expect(drainExecCall?.headers.get('X-Step-Up-Token')).toBe('totp-drain-tok');
    expect(drainExecCall?.headers.get('X-Approval-Request-Id')).toBe(APR_UUID);
    expect(drainExecCall?.body?.ignore_empty_dir).toBe(true);
    expect(drainExecCall?.body?.timeout_secs).toBe(90);
    expect(modal.text()).toContain('Evicted: 2');
    modal.unmount();
  });

  it('Class 1 & 2: HelmReposPanel + HelmChartDeployModal handle CRUD/Sync/Search, 422 HELM_RENDERER_UNAVAILABLE draft preservation, Dry-Run, and Install/Upgrade', async () => {
    const calls: { url: string; method: string; body: Record<string, unknown> | null }[] = [];
    const app = useAppStore();
    vi.spyOn(app, 'requestStepUp').mockResolvedValue(SOLO_DIRECT_CONFIRMATION_TOKEN);

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const body = typeof init?.body === 'string' ? (JSON.parse(init.body) as Record<string, unknown>) : null;
      calls.push({ url, method, body });

      if (method === 'GET' && url.includes('/api/v1/workloads/helm/releases')) {
        return jsonRes({ data: { releases: [] }, meta: { request_id: 'r-rel' } });
      }
      if (method === 'GET' && url.match(/\/api\/v1\/workloads\/helm\/repos(\?|$)/)) {
        return jsonRes({ data: [makeHelmRepo()], meta: { request_id: 'r-repos', has_more: false } });
      }
      if (method === 'POST' && url.includes(`/helm/repos/${REPO_ID}/sync`)) {
        return jsonRes({ data: { repo: makeHelmRepo({ charts_count: 5 }), charts_count: 5, total_versions: 12 }, meta: { request_id: 'r-sync' } });
      }
      if (method === 'GET' && url.includes(`/helm/repos/${REPO_ID}/charts/nginx-ingress/1.2.3`)) {
        return jsonRes({
          data: {
            repo_id: REPO_ID,
            chart: 'nginx-ingress',
            version: '1.2.3',
            app_version: '1.27.0',
            description: 'NGINX Ingress Controller',
            digest_sha256: 'b'.repeat(64),
            size_bytes: 2048,
            chart_yaml: 'apiVersion: v2\nname: nginx-ingress\nversion: 1.2.3\n',
            values_yaml: 'replicaCount: 1\n',
            readme_md: '# NGINX Ingress\n',
          },
          meta: { request_id: 'r-insp' },
        });
      }
      if (method === 'GET' && url.includes(`/helm/repos/${REPO_ID}/charts`)) {
        return jsonRes({
          data: { repo_id: REPO_ID, repo_name: 'bitnami-internal', total: 1, charts: [makeHelmChart()] },
          meta: { request_id: 'r-charts' },
        });
      }
      if (method === 'POST' && url.includes('/helm/releases/install')) {
        if (!body?.rendered_manifest) {
          return jsonRes(
            {
              error: {
                code: 'UNPROCESSABLE_ENTITY',
                message: 'HELM_RENDERER_UNAVAILABLE: configure HELM_BIN_PATH or supply rendered_manifest',
                request_id: 'r-422',
              },
            },
            422,
          );
        }
        if (body.dry_run) {
          return jsonRes({
            data: {
              dry_run: true,
              name: 'my-nginx',
              namespace: 'apps',
              next_revision: 1,
              chart: 'nginx-ingress',
              chart_version: '1.2.3',
              renderer: HELM_RENDERER_KIND.RENDERED_MANIFEST,
              has_privileged_scope: false,
              resources: [{ kind: 'ConfigMap', api_version: 'v1', namespace: 'apps', name: 'my-nginx-cfg' }],
              rendered_manifest: String(body.rendered_manifest),
              diff: [{ kind: 'ConfigMap', api_version: 'v1', namespace: 'apps', name: 'my-nginx-cfg', cluster_scoped: false, action: 'create', changed: true, before: null, after: {} }],
            },
            meta: { request_id: 'r-dry' },
          });
        }
        return jsonRes({
          data: {
            installed: true,
            upgraded: false,
            name: 'my-nginx',
            namespace: 'apps',
            revision: 1,
            status: 'deployed',
            chart: 'nginx-ingress',
            chart_version: '1.2.3',
            renderer: HELM_RENDERER_KIND.RENDERED_MANIFEST,
            applied_resources: 1,
          },
          meta: { request_id: 'r-inst' },
        }, 201);
      }
      return jsonRes({ data: {} });
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/workloads');
    await router.isReady();

    const tab = mount(HelmReleasesTab, {
      props: {
        clusters: [makeCluster()],
        selectedClusterId: CLUSTER_ID,
        selectedNamespace: 'apps',
        isAdmin: true,
        isOperatorOrHigher: true,
        requireFourEyes: false,
        workspaceId: WS_ID,
      },
      global: { plugins: [router, ui], stubs: { teleport: true } },
    });
    await flushPromises();

    // Switch to Repositories & Catalog sub-view
    await tab.find('[data-testid="helm-subview-repos"]').trigger('click');
    await flushPromises();
    expect(tab.text()).toContain('bitnami-internal');

    // Sync repo
    await tab.find(`[data-testid="helm-repo-sync-${REPO_ID}"]`).trigger('click');
    await flushPromises();
    expect(calls.some((c) => c.url.includes(`/helm/repos/${REPO_ID}/sync`))).toBe(true);

    // Open catalog & deploy chart
    await tab.find(`[data-testid="helm-repo-catalog-${REPO_ID}"]`).trigger('click');
    await flushPromises();
    expect(tab.text()).toContain('nginx-ingress');
    await tab.find('[data-testid="helm-chart-deploy-nginx-ingress"]').trigger('click');
    await flushPromises();

    // Chart values mode -> 422 HELM_RENDERER_UNAVAILABLE preserves release name & guides switch to Pre-Rendered YAML
    await tab.find('[data-testid="helm-deploy-name-input"]').setValue('my-nginx');
    await tab.find('[data-testid="helm-deploy-dryrun-btn"]').trigger('click');
    await flushPromises();

    expect(tab.find('[data-testid="helm-renderer-unavailable-banner"]').exists()).toBe(true);
    expect((tab.find('[data-testid="helm-deploy-name-input"]').element as HTMLInputElement).value).toBe('my-nginx');

    // 1-click switch to Pre-Rendered YAML without losing form state
    await tab.find('[data-testid="helm-switch-rendered-btn"]').trigger('click');
    await nextTick();
    await tab.find('[data-testid="helm-deploy-manifest-input"]').setValue(
      'apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: my-nginx-cfg\n',
    );
    await tab.find('[data-testid="helm-deploy-dryrun-btn"]').trigger('click');
    await flushPromises();
    expect(tab.find('[data-testid="helm-deploy-diff-list"]').text()).toContain('my-nginx-cfg');

    await tab.find('[data-testid="helm-deploy-submit-btn"]').trigger('click');
    await flushPromises();
    const installCall = calls.find((c) => c.url.includes('/helm/releases/install') && c.body?.dry_run === false);
    expect(installCall?.body?.name).toBe('my-nginx');
    tab.unmount();
  });

  // =========================================================================
  // CLASS 3: Concurrency, Double-Submit Lock & Stale Epoch Isolation
  // =========================================================================
  it('Class 3: Double-submit locks block duplicate Apply/Drain calls and stale epoch responses never clobber newer YAML or chart selections', async () => {
    let resolveYamlA!: (res: Response) => void;
    let resolveYamlB!: (res: Response) => void;
    let resolveApply!: (res: Response) => void;
    let applyCount = 0;

    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = String(input);
      if (url.includes('/cm-a/yaml')) {
        return new Promise<Response>((r) => { resolveYamlA = r; });
      }
      if (url.includes('/cm-b/yaml')) {
        return new Promise<Response>((r) => { resolveYamlB = r; });
      }
      if (url.includes('/apply')) {
        applyCount += 1;
        return new Promise<Response>((r) => { resolveApply = r; });
      }
      return Promise.resolve(jsonRes({ data: {} }));
    });

    const drawer = mount(K8sLiveYamlDrawer, {
      props: {
        open: true,
        target: makeExplorerItem({ kind: K8S_OPS_EXPLORER_KIND.CONFIGMAP, namespace: 'apps', name: 'cm-a' }),
        clusterId: CLUSTER_ID,
        isAdmin: true,
        isOperatorOrHigher: true,
        requireFourEyes: false,
      },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await nextTick();

    // Switch target to cm-b before cm-a resolves
    await drawer.setProps({
      target: makeExplorerItem({ kind: K8S_OPS_EXPLORER_KIND.CONFIGMAP, namespace: 'apps', name: 'cm-b' }),
    });
    await nextTick();

    // Resolve cm-b first, then stale cm-a later -> cm-a MUST NOT overwrite cm-b
    resolveYamlB(jsonRes({ data: { yaml: 'kind: ConfigMap\nmetadata:\n  name: cm-b\n', resource_version: '200', uid: 'u-b', masked: false }, meta: { request_id: 'rb' } }));
    await flushPromises();
    resolveYamlA(jsonRes({ data: { yaml: 'kind: ConfigMap\nmetadata:\n  name: cm-a\n', resource_version: '100', uid: 'u-a', masked: false }, meta: { request_id: 'ra' } }));
    await flushPromises();

    expect((drawer.find('[data-testid="k8s-yaml-textarea"]').element as HTMLTextAreaElement).value).toContain('cm-b');
    expect(drawer.find('[data-testid="k8s-yaml-rv-badge"]').text()).toContain('200');

    // Rapid double-click Apply -> strictly 1 in-flight request
    const applyBtn = drawer.find('[data-testid="k8s-yaml-apply-btn"]');
    await applyBtn.trigger('click');
    await applyBtn.trigger('click');
    await nextTick();
    expect(applyCount).toBe(1);

    resolveApply(jsonRes({ data: { applied: true, cluster_id: CLUSTER_ID, kind: 'config_map', namespace: 'apps', name: 'cm-b', resource_version: '201', action: 'applied' }, meta: { request_id: 'r-ap' } }));
    await flushPromises();
    drawer.unmount();

    // Verify chart search stale epoch isolation in HelmReposPanel
    let resolveQ1!: (res: Response) => void;
    let resolveQ2!: (res: Response) => void;
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = String(input);
      if (url.match(/\/api\/v1\/workloads\/helm\/repos(\?|$)/)) {
        return Promise.resolve(jsonRes({ data: [makeHelmRepo()], meta: { request_id: 'r-rep', has_more: false } }));
      }
      if (url.includes('q=old')) {
        return new Promise<Response>((r) => { resolveQ1 = r; });
      }
      if (url.includes('q=new')) {
        return new Promise<Response>((r) => { resolveQ2 = r; });
      }
      if (url.includes(`/helm/repos/${REPO_ID}/charts`)) {
        return Promise.resolve(jsonRes({ data: { repo_id: REPO_ID, repo_name: 'bitnami-internal', total: 1, charts: [makeHelmChart()] }, meta: { request_id: 'r-c0' } }));
      }
      return Promise.resolve(jsonRes({ data: {} }));
    });

    const panel = mount(HelmReposPanel, {
      props: { isAdmin: true, isOperatorOrHigher: true, requireFourEyes: false, workspaceId: WS_ID },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await flushPromises();
    await panel.find(`[data-testid="helm-repo-catalog-${REPO_ID}"]`).trigger('click');
    await flushPromises();

    await panel.find('[data-testid="helm-chart-search-input"]').setValue('old');
    await panel.find('[data-testid="helm-chart-search-btn"]').trigger('click');
    await nextTick();
    await panel.find('[data-testid="helm-chart-search-input"]').setValue('new');
    await panel.find('[data-testid="helm-chart-search-btn"]').trigger('click');
    await nextTick();

    resolveQ2(jsonRes({ data: { repo_id: REPO_ID, repo_name: 'bitnami-internal', total: 1, charts: [makeHelmChart({ name: 'fresh-chart' })] }, meta: { request_id: 'r-q2' } }));
    await flushPromises();
    resolveQ1(jsonRes({ data: { repo_id: REPO_ID, repo_name: 'bitnami-internal', total: 1, charts: [makeHelmChart({ name: 'stale-chart' })] }, meta: { request_id: 'r-q1' } }));
    await flushPromises();

    expect(panel.text()).toContain('fresh-chart');
    expect(panel.text()).not.toContain('stale-chart');
    panel.unmount();
  });

  // =========================================================================
  // CLASS 2 (Extended): YAML 409 Conflict, Privileged Team 4-Eyes, Secret Redirect,
  //                     Secret Delete Governance, Helm Repo CRUD & Upgrade Mode
  // =========================================================================
  it('Class 2: K8sLiveYamlDrawer handles 409 Conflict reload, Secret redirect, and privileged kube-system Team 4-Eyes', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-team', makeProfile({ governance_mode: 'team_four_eyes', totp_enabled: true }));
    const app = useAppStore();
    vi.spyOn(app, 'requestStepUp').mockResolvedValue('totp-yaml-tok');

    const calls: { url: string; method: string; headers: Headers; body: Record<string, unknown> | null }[] = [];
    let yamlRv = '10';
    let firstApply = true;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const body = typeof init?.body === 'string' ? (JSON.parse(init.body) as Record<string, unknown>) : null;
      calls.push({ url, method, headers: new Headers(init?.headers), body });
      if (url.includes('/api/v1/approvals')) {
        return jsonRes({ data: [], meta: { request_id: 'r-apr' } });
      }
      if (url.includes('/secret/apps/db-creds/yaml')) {
        return jsonRes({
          data: { yaml: 'apiVersion: v1\nkind: Secret\ndata:\n  K: "[REDACTED]"\n', resource_version: '5', uid: 'u-sec', masked: true },
          meta: { request_id: 'r-sec' },
        });
      }
      if (url.includes('/config_map/kube-system/coredns/yaml')) {
        return jsonRes({
          data: { yaml: `apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: coredns\n  namespace: kube-system\ndata:\n  rv: "${yamlRv}"\n`, resource_version: yamlRv, uid: 'u-cm', masked: false },
          meta: { request_id: 'r-get' },
        });
      }
      if (url.includes('/apply')) {
        if (firstApply) {
          firstApply = false;
          yamlRv = '11';
          return jsonRes({ error: { code: 'CONFLICT', message: 'resourceVersion conflict: expected 10, live is 11', request_id: 'r-409' } }, 409);
        }
        return jsonRes({
          data: { applied: true, cluster_id: CLUSTER_ID, kind: 'config_map', namespace: 'kube-system', name: 'coredns', resource_version: '12', action: 'applied' },
          meta: { request_id: 'r-ok' },
        });
      }
      return jsonRes({ data: {} });
    });

    // 1. Secret target directs user to Secret Inspector and hides Apply button
    const secDrawer = mount(K8sLiveYamlDrawer, {
      props: {
        open: true,
        target: makeExplorerItem({ kind: K8S_OPS_EXPLORER_KIND.SECRET, namespace: 'apps', name: 'db-creds' }),
        clusterId: CLUSTER_ID,
        isAdmin: true,
        isOperatorOrHigher: true,
        requireFourEyes: true,
      },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await flushPromises();
    expect(secDrawer.find('[data-testid="k8s-yaml-masked-badge"]').exists()).toBe(true);
    expect(secDrawer.find('[data-testid="k8s-yaml-secret-redirect"]').exists()).toBe(true);
    expect(secDrawer.find('[data-testid="k8s-yaml-apply-btn"]').exists()).toBe(false);
    await secDrawer.find('[data-testid="k8s-yaml-open-secret-inspector-btn"]').trigger('click');
    expect(secDrawer.emitted('open-secret-inspector')?.length).toBe(1);
    secDrawer.unmount();

    // 2. Privileged kube-system ConfigMap shows Team 4-Eyes + handles 409 Conflict -> Reload -> Apply
    const privDrawer = mount(K8sLiveYamlDrawer, {
      props: {
        open: true,
        target: makeExplorerItem({ kind: K8S_OPS_EXPLORER_KIND.CONFIGMAP, namespace: 'kube-system', name: 'coredns' }),
        clusterId: CLUSTER_ID,
        isAdmin: true,
        isOperatorOrHigher: true,
        requireFourEyes: true,
      },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await flushPromises();
    expect(privDrawer.find('[data-testid="four-eyes-approval-bar"]').exists()).toBe(true);
    await privDrawer.find('[data-testid="k8s-yaml-approval-input"]').setValue(APR_UUID);
    await privDrawer.find('[data-testid="k8s-yaml-apply-btn"]').trigger('click');
    await flushPromises();

    expect(privDrawer.find('[data-testid="k8s-yaml-conflict-banner"]').exists()).toBe(true);
    await privDrawer.find('[data-testid="k8s-yaml-conflict-reload-btn"]').trigger('click');
    await flushPromises();
    expect(privDrawer.find('[data-testid="k8s-yaml-rv-badge"]').text()).toContain('11');

    await privDrawer.find('[data-testid="k8s-yaml-approval-input"]').setValue(APR_UUID);
    await privDrawer.find('[data-testid="k8s-yaml-apply-btn"]').trigger('click');
    await flushPromises();
    const okApply = calls.filter((c) => c.url.includes('/apply')).at(-1);
    expect(okApply?.headers.get('X-Step-Up-Token')).toBe('totp-yaml-tok');
    expect(okApply?.headers.get('X-Approval-Request-Id')).toBe(APR_UUID);
    expect(okApply?.body?.expected_resource_version).toBe('11');
    privDrawer.unmount();
  });

  it('Class 2: Explorer enforces Secret delete governance (Opaque uses k8s.secret.mutate; helm release secret blocked) and HelmChartDeployModal upgrades with Team 4-Eyes', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-team', makeProfile({ governance_mode: 'team_four_eyes', totp_enabled: true }));
    const app = useAppStore();
    const stepUpSpy = vi.spyOn(app, 'requestStepUp').mockResolvedValue('totp-gov-tok');

    const calls: { url: string; method: string; headers: Headers; body: Record<string, unknown> | null }[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const body = typeof init?.body === 'string' ? (JSON.parse(init.body) as Record<string, unknown>) : null;
      calls.push({ url, method, headers: new Headers(init?.headers), body });
      if (url.includes('/api/v1/approvals')) {
        return jsonRes({ data: [], meta: { request_id: 'r-apr' } });
      }
      if (method === 'GET' && url.includes('/api/v1/workloads/k8s/resources')) {
        return jsonRes({
          data: {
            cluster_id: CLUSTER_ID,
            kind: 'secret',
            items: [
              makeExplorerItem({ kind: K8S_OPS_EXPLORER_KIND.SECRET, namespace: 'apps', name: 'app-secret', summary: 'type=Opaque, 2 key(s)' }),
              makeExplorerItem({ kind: K8S_OPS_EXPLORER_KIND.SECRET, namespace: 'apps', name: 'sh.helm.release.v1.demo.v1', summary: 'type=helm.sh/release.v1, 1 key(s)' }),
            ],
          },
          meta: { request_id: 'r-sec-list' },
        });
      }
      if (method === 'DELETE' && url.includes('/secret/apps/app-secret')) {
        return jsonRes({ data: { deleted: true }, meta: { request_id: 'r-del' } });
      }
      if (method === 'POST' && url.includes('/helm/releases/apps/demo/upgrade')) {
        return jsonRes({
          data: { installed: false, upgraded: true, name: 'demo', namespace: 'apps', revision: 2, status: 'deployed', chart: 'demo-chart', chart_version: '1.1.0', renderer: HELM_RENDERER_KIND.RENDERED_MANIFEST, applied_resources: 1 },
          meta: { request_id: 'r-upg' },
        });
      }
      return jsonRes({ data: {} });
    });

    const exp = mount(K8sResourceExplorerPanel, {
      props: {
        clusterId: CLUSTER_ID,
        namespace: 'apps',
        search: '',
        isAdmin: true,
        isOperatorOrHigher: true,
        requireFourEyes: true,
        workspaceId: WS_ID,
      },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await flushPromises();
    await exp.find('[data-testid="k8s-kind-pill-secret"]').trigger('click');
    await flushPromises();

    // Helm release metadata Secret has NO Delete button; Opaque Secret has Delete button
    expect(exp.find('[data-testid="k8s-delete-btn-apps-sh.helm.release.v1.demo.v1"]').exists()).toBe(false);
    expect(exp.find('[data-testid="k8s-delete-btn-apps-app-secret"]').exists()).toBe(true);
    await exp.find('[data-testid="k8s-delete-btn-apps-app-secret"]').trigger('click');
    await flushPromises();
    await exp.find('[data-testid="k8s-delete-approval-input"]').setValue(APR_UUID);
    await exp.find('[data-testid="k8s-delete-confirm-btn"]').trigger('click');
    await flushPromises();

    expect(stepUpSpy).toHaveBeenCalledWith(expect.objectContaining({ action: ACTION_K8S_SECRET_MUTATE }));
    const secDel = calls.find((c) => c.method === 'DELETE' && c.url.includes('/secret/apps/app-secret'));
    expect(secDel?.headers.get('X-Approval-Request-Id')).toBe(APR_UUID);
    exp.unmount();

    // HelmChartDeployModal Upgrade Mode with Team 4-Eyes
    const upgModal = mount(HelmChartDeployModal, {
      props: {
        open: true,
        mode: HELM_DEPLOY_OP.UPGRADE,
        clusterId: CLUSTER_ID,
        defaultNamespace: 'apps',
        existingRelease: {
          name: 'demo',
          namespace: 'apps',
          revision: 1,
          status: 'deployed',
          chart: 'demo-chart',
          chart_version: '1.1.0',
          app_version: '1.0.0',
          updated_at: '2026-12-10T00:00:00Z',
          description: 'Initial',
        },
        isAdmin: true,
        requireFourEyes: true,
      },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await flushPromises();
    await upgModal.find('[data-testid="helm-deploy-manifest-input"]').setValue(
      'apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: demo-v2\n',
    );
    await upgModal.find('[data-testid="helm-deploy-approval-input"]').setValue(APR_UUID);
    await upgModal.find('[data-testid="helm-deploy-submit-btn"]').trigger('click');
    await flushPromises();

    const upgCall = calls.find((c) => c.url.includes('/helm/releases/apps/demo/upgrade'));
    expect(upgCall?.headers.get('X-Step-Up-Token')).toBe('totp-gov-tok');
    expect(upgCall?.headers.get('X-Approval-Request-Id')).toBe(APR_UUID);
    expect(upgModal.emitted('deployed')?.length).toBe(1);
    upgModal.unmount();
  });

  it('Class 1, 2 & 3: HelmReposPanel CRUD wipes auth secret on close and K8sNodeDrainModal enforces double-submit lock', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-m4-solo', makeProfile());
    const app = useAppStore();
    vi.spyOn(app, 'requestStepUp').mockResolvedValue(SOLO_DIRECT_CONFIRMATION_TOKEN);

    const calls: { url: string; method: string; body: Record<string, unknown> | null }[] = [];
    const dynBearer = ['helm_', 'tok_', 'abc987'].join('');
    let repoList = [makeHelmRepo()];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const body = typeof init?.body === 'string' ? (JSON.parse(init.body) as Record<string, unknown>) : null;
      calls.push({ url, method, body });
      if (method === 'GET' && url.match(/\/api\/v1\/workloads\/helm\/repos(\?|$)/)) {
        return jsonRes({ data: repoList, meta: { request_id: 'r-list', has_more: false } });
      }
      if (method === 'POST' && url.endsWith('/api/v1/workloads/helm/repos')) {
        const created = makeHelmRepo({ id: 'dddddddd-1111-4222-8333-444444444402', name: String(body?.name ?? 'new-repo'), url: String(body?.url ?? 'https://example.com/new'), auth_kind: HELM_REPO_AUTH_KIND.BEARER, has_auth: true });
        repoList = [...repoList, created];
        return jsonRes({ data: created, meta: { request_id: 'r-create' } }, 201);
      }
      if (method === 'PUT' && url.includes(`/helm/repos/${REPO_ID}`)) {
        return jsonRes({ data: makeHelmRepo({ name: String(body?.name ?? 'updated') }), meta: { request_id: 'r-upd' } });
      }
      if (method === 'DELETE' && url.includes(`/helm/repos/${REPO_ID}`)) {
        repoList = repoList.filter((r) => r.id !== REPO_ID);
        return jsonRes({ data: { deleted: true, id: REPO_ID }, meta: { request_id: 'r-del' } });
      }
      return jsonRes({ data: {} });
    });

    const panel = mount(HelmReposPanel, {
      props: { isAdmin: true, isOperatorOrHigher: true, requireFourEyes: false, workspaceId: WS_ID },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await flushPromises();

    // Create repo with Bearer token
    await panel.find('[data-testid="helm-repo-add-btn"]').trigger('click');
    await panel.find('[data-testid="helm-repo-name-input"]').setValue('private-charts');
    await panel.find('[data-testid="helm-repo-url-input"]').setValue('https://example.com/private');
    await panel.find('[data-testid="helm-repo-auth-select"]').setValue(HELM_REPO_AUTH_KIND.BEARER);
    const secInput = panel.find('[data-testid="helm-repo-secret-input"]');
    expect(secInput.attributes('type')).toBe('password');
    expect(secInput.attributes('autocomplete')).toBe('off');
    await secInput.setValue(dynBearer);
    await panel.find('[data-testid="helm-repo-form"]').trigger('submit');
    await flushPromises();
    expect(calls.some((c) => c.method === 'POST' && c.url.endsWith('/helm/repos') && c.body?.secret === dynBearer)).toBe(true);
    // Secret wiped on form close
    expect(panel.html()).not.toContain(dynBearer);

    // Edit repo
    await panel.find(`[data-testid="helm-repo-edit-${REPO_ID}"]`).trigger('click');
    await panel.find('[data-testid="helm-repo-name-input"]').setValue('bitnami-renamed');
    await panel.find('[data-testid="helm-repo-form"]').trigger('submit');
    await flushPromises();
    expect(calls.some((c) => c.method === 'PUT' && c.url.includes(`/helm/repos/${REPO_ID}`))).toBe(true);

    // Delete repo
    await panel.find(`[data-testid="helm-repo-delete-${REPO_ID}"]`).trigger('click');
    await panel.find('[data-testid="helm-repo-delete-confirm-btn"]').trigger('click');
    await flushPromises();
    expect(calls.some((c) => c.method === 'DELETE' && c.url.includes(`/helm/repos/${REPO_ID}`))).toBe(true);
    panel.unmount();

    // Class 3: Double-submit lock on K8sNodeDrainModal Execute Drain
    let drainCalls = 0;
    let resolveDrain!: (res: Response) => void;
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      if (String(input).includes('/nodes/worker-09/drain')) {
        drainCalls += 1;
        return new Promise<Response>((r) => { resolveDrain = r; });
      }
      return Promise.resolve(jsonRes({ data: {} }));
    });
    const drainModal = mount(K8sNodeDrainModal, {
      props: {
        open: true,
        node: makeExplorerItem({ kind: K8S_OPS_EXPLORER_KIND.NODE, namespace: null, name: 'worker-09' }),
        clusterId: CLUSTER_ID,
        requireFourEyes: false,
      },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await nextTick();
    const execBtn = drainModal.find('[data-testid="k8s-drain-execute-btn"]');
    await execBtn.trigger('click');
    await execBtn.trigger('click');
    await flushPromises();
    expect(drainCalls).toBe(1);
    resolveDrain(jsonRes({
      data: { node_name: 'worker-09', dry_run: false, cordoned: true, evicted_count: 1, skipped_count: 0, pdb_blocked_count: 0, failed_count: 0, timed_out: false, pods: [] },
      meta: { request_id: 'r-d' },
    }));
    await flushPromises();
    drainModal.unmount();
  });

  // Verify exported constants & types remain intact for 4-Eyes actions
  it('Class 1: Exports exact Stage 5 M4 4-Eyes action constants and friendly approval labels', () => {
    expect(ACTION_K8S_KUBE_SYSTEM_MUTATE).toBe('k8s.kube_system.mutate');
    expect(ACTION_K8S_SECRET_MUTATE).toBe('k8s.secret.mutate');
    expect(ACTION_HOST_DRAIN).toBe('host.drain');
    expect(ACTION_HELM_REPO_MUTATE).toBe('helm.repo.mutate');
    expect(ACTION_HELM_REPO_DELETE).toBe('helm.repo.delete');
    expect(ACTION_HELM_INSTALL).toBe('helm.install');
    expect(ACTION_HELM_UPGRADE).toBe('helm.upgrade');
    expect(formatApprovalActionLabel(ACTION_K8S_SECRET_MUTATE)).toBe('Kubernetes Secret Mutation');
    expect(formatApprovalActionLabel(ACTION_HELM_REPO_MUTATE)).toBe('Update Helm Repository');
    expect(formatApprovalActionLabel(ACTION_HELM_REPO_DELETE)).toBe('Delete Helm Repository');
    expect(formatApprovalActionLabel(ACTION_HELM_INSTALL)).toBe('Install Helm Release');
    expect(formatApprovalActionLabel(ACTION_HELM_UPGRADE)).toBe('Upgrade Helm Release');
  });

  // =========================================================================
  // REVIEW REGRESSION SUITE (P0 + P1 + P2)
  // =========================================================================
  it('Review P0: In-flight Secret /reveal is aborted and ignored on drawer close/target switch with zero plaintext leak', async () => {
    const app = useAppStore();
    vi.spyOn(app, 'requestStepUp').mockResolvedValue(SOLO_DIRECT_CONFIRMATION_TOKEN);

    const leakedVal = ['plain_', 'secret_', 'never_leak'].join('');
    let resolveReveal!: (res: Response) => void;
    let revealSignal: AbortSignal | undefined;
    let metaSignal: AbortSignal | undefined;

    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = String(input);
      if (url.includes('/k8s/secrets/apps/sec-a/reveal')) {
        revealSignal = init?.signal ?? undefined;
        return new Promise<Response>((r) => { resolveReveal = r; });
      }
      if (url.includes('/k8s/secrets?') || url.endsWith('/k8s/secrets')) {
        metaSignal = init?.signal ?? undefined;
        return Promise.resolve(jsonRes({
          data: {
            cluster_id: CLUSTER_ID,
            items: [{
              name: 'sec-a', namespace: 'apps', secret_type: 'Opaque',
              key_names: ['API_KEY'], keys_count: 1, resource_version: '50',
              immutable: false, managed_by_helm: false, created_at: null,
            }],
          },
          meta: { request_id: 'r-m' },
        }));
      }
      return Promise.resolve(jsonRes({ data: {} }));
    });

    const drawer = mount(K8sSecretInspectorDrawer, {
      props: {
        open: true,
        target: makeExplorerItem({ kind: K8S_OPS_EXPLORER_KIND.SECRET, namespace: 'apps', name: 'sec-a', summary: 'type=Opaque, keys=1' }),
        clusterId: CLUSTER_ID,
        isAdmin: true,
        isOperatorOrHigher: true,
        requireFourEyes: false,
      },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await flushPromises();

    // Start /reveal, then immediately close drawer before /reveal resolves
    await drawer.find('[data-testid="k8s-secret-reveal-btn"]').trigger('click');
    await nextTick();
    await nextTick();
    expect(revealSignal).toBeDefined();
    expect(revealSignal?.aborted).toBe(false);
    expect(metaSignal).toBeDefined();

    await drawer.setProps({ open: false });
    await nextTick();
    expect(revealSignal?.aborted).toBe(true);

    // Late resolution of stale /reveal MUST NOT populate DOM or reactive state
    resolveReveal(jsonRes({
      data: {
        name: 'sec-a', namespace: 'apps', secret_type: 'Opaque', resource_version: '51', immutable: false,
        entries: [{ key: 'API_KEY', encoding: SECRET_VALUE_ENCODING.UTF8, value: leakedVal, size_bytes: leakedVal.length }],
      },
      meta: { request_id: 'r-rev-late' },
    }));
    await flushPromises();

    // Reopen drawer on another target -> zero stale plaintext present
    await drawer.setProps({
      open: true,
      target: makeExplorerItem({ kind: K8S_OPS_EXPLORER_KIND.SECRET, namespace: 'apps', name: 'sec-b', summary: 'type=Opaque, keys=0' }),
    });
    await flushPromises();
    expect(drawer.html()).not.toContain(leakedVal);
    expect(drawer.find('[data-testid="k8s-secret-editor-table"]').exists()).toBe(false);
    drawer.unmount();
  });

  it('Review P1 #2: Non-Admin Viewer/Operator cannot trigger Step-Up in HelmChartDeployModal or K8sNodeDrainModal', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-viewer', makeProfile({
      workspaces: [{ id: WS_ID, name: 'Default', slug: 'default', role: 'viewer' }],
      governance_mode: GOVERNANCE_MODE.TEAM_FOUR_EYES,
    }));
    const app = useAppStore();
    const stepUpSpy = vi.spyOn(app, 'requestStepUp').mockResolvedValue('should-never-run');

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.match(/\/api\/v1\/workloads\/helm\/repos(\?|$)/)) {
        return jsonRes({ data: [makeHelmRepo()], meta: { request_id: 'r-l' } });
      }
      if (url.includes(`/helm/repos/${REPO_ID}/charts/nginx-ingress/`)) {
        return jsonRes({
          data: {
            repo_id: REPO_ID, chart: 'nginx-ingress', version: '1.2.3', app_version: '1.27.0',
            description: 'NGINX', digest_sha256: 'c'.repeat(64), size_bytes: 512,
            chart_yaml: 'apiVersion: v2\nname: nginx-ingress\n', values_yaml: 'replicaCount: 1\n', readme_md: '# ReadOnly\n',
          },
          meta: { request_id: 'r-i' },
        });
      }
      if (url.includes(`/helm/repos/${REPO_ID}/charts`)) {
        return jsonRes({ data: { repo_id: REPO_ID, repo_name: 'bitnami-internal', total: 1, charts: [makeHelmChart()] }, meta: { request_id: 'r-c' } });
      }
      return jsonRes({ data: {} });
    });

    // HelmReposPanel shows "Inspect Chart" for non-Admin
    const reposPanel = mount(HelmReposPanel, {
      props: { isAdmin: false, isOperatorOrHigher: false, requireFourEyes: true, workspaceId: WS_ID },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await flushPromises();
    await reposPanel.find(`[data-testid="helm-repo-catalog-${REPO_ID}"]`).trigger('click');
    await flushPromises();
    expect(reposPanel.find('[data-testid="helm-chart-deploy-nginx-ingress"]').text().trim()).toBe('Inspect Chart');
    reposPanel.unmount();

    // HelmChartDeployModal hides Dry-Run & Deploy buttons and preserves Chart inspection for non-Admin
    const deployModal = mount(HelmChartDeployModal, {
      props: {
        open: true, mode: HELM_DEPLOY_OP.INSTALL, clusterId: CLUSTER_ID, defaultNamespace: 'apps',
        repo: makeHelmRepo(), chart: makeHelmChart(), initialVersion: '1.2.3', isAdmin: false, requireFourEyes: true,
      },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await flushPromises();
    expect(deployModal.find('[data-testid="helm-chart-meta-box"]').text()).toContain('replicaCount: 1');
    expect(deployModal.find('[data-testid="helm-deploy-dryrun-btn"]').exists()).toBe(false);
    expect(deployModal.find('[data-testid="helm-deploy-submit-btn"]').exists()).toBe(false);
    expect(deployModal.find('[data-testid="helm-deploy-readonly-hint"]').exists()).toBe(true);
    deployModal.unmount();

    // K8sNodeDrainModal hides & guards Preview/Drain when !auth.isAdmin
    const drainModal = mount(K8sNodeDrainModal, {
      props: {
        open: true,
        node: makeExplorerItem({ kind: K8S_OPS_EXPLORER_KIND.NODE, namespace: null, name: 'worker-ro' }),
        clusterId: CLUSTER_ID,
        requireFourEyes: true,
      },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await nextTick();
    expect(drainModal.find('[data-testid="k8s-drain-preview-btn"]').exists()).toBe(false);
    expect(drainModal.find('[data-testid="k8s-drain-execute-btn"]').exists()).toBe(false);
    expect(stepUpSpy).not.toHaveBeenCalled();
    drainModal.unmount();
  });

  it('Review P1 #3 & #4 & #5: Replace-mode clears remove_keys in Secret 4-Eyes, Helm repo NONE/BASIC/CA parity, and Team 4-Eyes Helm chart-values hint', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-team', makeProfile({ governance_mode: GOVERNANCE_MODE.TEAM_FOUR_EYES }));
    const app = useAppStore();
    vi.spyOn(app, 'requestStepUp').mockResolvedValue('totp-review-tok');

    // (P1 #4a) Unit parity: buildHelmRepoUpdateApprovalPayload gates secret on authKind !== NONE
    const nonePayload = await buildHelmRepoUpdateApprovalPayload({
      repoId: REPO_ID, name: 'repo', url: 'https://example.com/charts/',
      authKind: HELM_REPO_AUTH_KIND.NONE, username: 'ignored', secret: ['stale_', 'secret'].join(''),
      hasCaCert: false, caCertPem: null,
    });
    expect(nonePayload.secret_changed).toBe(false);
    expect(nonePayload.secret_sha256).toBeNull();
    expect(nonePayload.username).toBeNull();

    // (P1 #3) K8sSecretInspectorDrawer: removing a key in Merge then switching to Replace clears remove_keys
    const dynVal = ['val_', 'keep_', '123'].join('');
    const approvalBodies: Record<string, unknown>[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const body = typeof init?.body === 'string' ? (JSON.parse(init.body) as Record<string, unknown>) : null;
      if (url.includes('/api/v1/approvals') && method === 'POST') {
        if (body) approvalBodies.push(body);
        return jsonRes({ data: { id: APR_UUID, status: 'pending', action_kind: body?.action_kind, target_id: body?.target_id, payload_sha256: body?.payload_sha256, requested_by: 'u1', approved_by: null, created_at: '2026-12-10T00:00:00Z', decided_at: null, expires_at: '2026-12-11T00:00:00Z' } }, 201);
      }
      if (url.includes('/api/v1/approvals') && method === 'GET') {
        return jsonRes({ data: [] });
      }
      if (url.includes('/k8s/secrets/apps/sec-rm/reveal')) {
        return jsonRes({
          data: {
            name: 'sec-rm', namespace: 'apps', secret_type: 'Opaque', resource_version: '90', immutable: false,
            entries: [
              { key: 'KEEP', encoding: SECRET_VALUE_ENCODING.UTF8, value: dynVal, size_bytes: dynVal.length },
              { key: 'DROP', encoding: SECRET_VALUE_ENCODING.UTF8, value: 'x', size_bytes: 1 },
            ],
          },
        });
      }
      if (url.includes('/k8s/secrets')) {
        return jsonRes({
          data: {
            cluster_id: CLUSTER_ID,
            items: [{
              name: 'sec-rm', namespace: 'apps', secret_type: 'Opaque',
              key_names: ['DROP', 'KEEP'], keys_count: 2, resource_version: '90',
              immutable: false, managed_by_helm: false, created_at: null,
            }],
          },
        });
      }
      if (url.includes(`/helm/repos/${REPO_ID}/charts/nginx-ingress/`)) {
        return jsonRes({
          data: {
            repo_id: REPO_ID, chart: 'nginx-ingress', version: '1.2.3', app_version: '1.27.0',
            description: 'NGINX', digest_sha256: 'd'.repeat(64), size_bytes: 1024,
            chart_yaml: 'apiVersion: v2\nname: nginx-ingress\n', values_yaml: 'replicaCount: 1\n', readme_md: '# NGINX\n',
          },
        });
      }
      if (url.match(/\/api\/v1\/workloads\/helm\/repos(\?|$)/)) {
        return jsonRes({
          data: [makeHelmRepo({ auth_kind: HELM_REPO_AUTH_KIND.BASIC, username: 'ci-bot', has_auth: true, has_ca_cert: true })],
        });
      }
      return jsonRes({ data: {} });
    });

    const secDrawer = mount(K8sSecretInspectorDrawer, {
      props: {
        open: true,
        target: makeExplorerItem({ kind: K8S_OPS_EXPLORER_KIND.SECRET, namespace: 'apps', name: 'sec-rm', summary: 'type=Opaque, keys=2' }),
        clusterId: CLUSTER_ID, isAdmin: true, isOperatorOrHigher: true, requireFourEyes: true,
      },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await flushPromises();
    await secDrawer.find('[data-testid="k8s-secret-reveal-btn"]').trigger('click');
    await flushPromises();
    // Remove DROP row in Merge mode, then switch to Replace mode
    await secDrawer.find('[data-testid="k8s-secret-rm-1"]').trigger('click');
    await nextTick();
    expect(secDrawer.text()).toContain('Scheduled for removal');
    await secDrawer.find('[data-testid="k8s-secret-mode-replace"]').trigger('click');
    await flushPromises();
    expect(secDrawer.text()).not.toContain('Scheduled for removal');
    // Request approval -> payload hash MUST match replace mode with remove_keys: []
    const reqBtn = secDrawer.find('[data-testid="k8s-secret-request-approval-btn"]');
    expect(reqBtn.exists()).toBe(true);
    await reqBtn.trigger('click');
    await flushPromises();
    const expectedPayload = await buildK8sSecretUpdateApprovalPayload({
      clusterId: CLUSTER_ID, namespace: 'apps', name: 'sec-rm', secretType: 'Opaque',
      mode: SECRET_UPDATE_MODE.REPLACE, expectedResourceVersion: '90',
      entries: [{ key: 'KEEP', encoding: SECRET_WRITE_ENCODING.UTF8, value: dynVal }],
      finalKeyNames: ['KEEP'], removeKeys: [],
    });
    expect(expectedPayload.remove_keys).toEqual([]);
    expect(approvalBodies[approvalBodies.length - 1]?.payload).toEqual(expectedPayload);
    secDrawer.unmount();

    // (P1 #4b) HelmReposPanel: edit repo with stored CA in Team 4-Eyes shows CA hint, disables request until CA resolved, preserves BASIC username, and NONE wipes secret
    const reposPanel = mount(HelmReposPanel, {
      props: { isAdmin: true, isOperatorOrHigher: true, requireFourEyes: true, workspaceId: WS_ID },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await flushPromises();
    await reposPanel.find(`[data-testid="helm-repo-edit-${REPO_ID}"]`).trigger('click');
    await flushPromises();
    expect(reposPanel.find('[data-testid="helm-repo-ca-four-eyes-hint"]').exists()).toBe(true);
    expect(reposPanel.find('[data-testid="four-eyes-request-btn"]').attributes('disabled')).toBeDefined();
    // Clearing BASIC username input preserves existing repo.username ('ci-bot') in 4-Eyes hash once CA is cleared
    await reposPanel.find('[data-testid="helm-repo-username-input"]').setValue('');
    const clearCaBox = reposPanel.find('input[type="checkbox"]');
    await clearCaBox.setValue(true);
    await flushPromises();
    expect(reposPanel.find('[data-testid="helm-repo-ca-four-eyes-hint"]').exists()).toBe(false);
    approvalBodies.length = 0;
    await reposPanel.find('[data-testid="four-eyes-request-btn"]').trigger('click');
    await flushPromises();
    const expectedRepoPayload = await buildHelmRepoUpdateApprovalPayload({
      repoId: REPO_ID, name: 'bitnami-internal', url: makeHelmRepo().url,
      authKind: HELM_REPO_AUTH_KIND.BASIC, username: 'ci-bot', secret: null, hasCaCert: false, caCertPem: null,
    });
    expect(approvalBodies[approvalBodies.length - 1]?.payload).toEqual(expectedRepoPayload);
    const tmpPass = ['basic_', 'pw_', 'wipe'].join('');
    await reposPanel.find('[data-testid="helm-repo-secret-input"]').setValue(tmpPass);
    await reposPanel.find('[data-testid="helm-repo-auth-select"]').setValue(HELM_REPO_AUTH_KIND.NONE);
    await nextTick();
    expect(reposPanel.html()).not.toContain(tmpPass);
    reposPanel.unmount();

    // (P1 #5) HelmChartDeployModal in Team 4-Eyes + CHART_VALUES guides user to Pre-Rendered YAML instead of hashing sanitized JSON
    const deployModal = mount(HelmChartDeployModal, {
      props: {
        open: true, mode: HELM_DEPLOY_OP.INSTALL, clusterId: CLUSTER_ID, defaultNamespace: 'apps',
        repo: makeHelmRepo(), chart: makeHelmChart(), initialVersion: '1.2.3', isAdmin: true, requireFourEyes: true,
      },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await flushPromises();
    expect(deployModal.find('[data-testid="helm-four-eyes-rendered-hint"]').exists()).toBe(true);
    await deployModal.find('[data-testid="helm-four-eyes-switch-rendered-btn"]').trigger('click');
    await nextTick();
    expect(deployModal.find('[data-testid="helm-four-eyes-rendered-hint"]').exists()).toBe(false);
    expect(deployModal.find('[data-testid="helm-deploy-manifest-input"]').exists()).toBe(true);
    deployModal.unmount();
  });

  it('Review P1 #6 & #7 & P2: DaemonSet kube-system defaults 4-Eyes to Restart, kube-system CronJob uses GuardModal, and stale fetches abort cleanly', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-team', makeProfile({ governance_mode: GOVERNANCE_MODE.TEAM_FOUR_EYES }));
    const app = useAppStore();
    vi.spyOn(app, 'requestStepUp').mockResolvedValue('totp-ks-tok');

    let diffSignal: AbortSignal | undefined;
    const revSignals: (AbortSignal | undefined)[] = [];
    const cronHeadersList: Headers[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.includes('/api/v1/approvals')) return Promise.resolve(jsonRes({ data: [] }));
      if (url.includes('/workloads/daemon_set/kube-system/kube-proxy/revisions')) {
        revSignals.push(init?.signal ?? undefined);
        return new Promise<Response>(() => {});
      }
      if (url.includes('/workloads/daemon_set/kube-system/kube-proxy/restart')) {
        return Promise.resolve(jsonRes({ data: { restarted: true, kind: 'daemon_set', namespace: 'kube-system', name: 'kube-proxy', restarted_at: '2026-12-10T00:00:00Z' } }));
      }
      if (url.includes('/k8s/resources?')) {
        return Promise.resolve(jsonRes({
          data: {
            cluster_id: CLUSTER_ID,
            items: [makeExplorerItem({ kind: K8S_OPS_EXPLORER_KIND.CRONJOB, namespace: 'kube-system', name: 'etcd-backup', summary: '0 * * * *' })],
          },
        }));
      }
      if (url.includes('/cronjobs/kube-system/etcd-backup/trigger')) {
        cronHeadersList.push(new Headers(init?.headers));
        return Promise.resolve(jsonRes({ data: { job_name: 'etcd-backup-manual-1', namespace: 'kube-system', cronjob_name: 'etcd-backup', uid: 'u-cj' } }, 201));
      }
      if (url.includes('/dry-run-diff')) {
        diffSignal = init?.signal ?? undefined;
        return new Promise<Response>(() => {});
      }
      if (url.includes('/yaml')) {
        return Promise.resolve(jsonRes({
          data: { yaml: 'apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: coredns\n  namespace: kube-system\n', resource_version: '77', uid: 'u-cm', masked: false },
        }));
      }
      if (method === 'POST' && url.includes('/apply')) {
        return Promise.resolve(jsonRes({ data: { applied: true, cluster_id: CLUSTER_ID, kind: 'configmap', namespace: 'kube-system', name: 'coredns', resource_version: '78', action: 'updated' } }));
      }
      return Promise.resolve(jsonRes({ data: {} }));
    });

    // (P1 #6a + #7) DaemonSet in kube-system defaults to RESTART op & aborts in-flight revisions fetch on Restart
    const rollout = mount(K8sRolloutDrawer, {
      props: {
        open: true,
        target: makeExplorerItem({ kind: K8S_OPS_EXPLORER_KIND.DAEMONSET, namespace: 'kube-system', name: 'kube-proxy' }),
        clusterId: CLUSTER_ID, isAdmin: true, isOperatorOrHigher: true, requireFourEyes: true,
      },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await nextTick();
    expect(rollout.find('[data-testid="k8s-rollout-op-scale"]').exists()).toBe(false);
    expect(rollout.find('[data-testid="k8s-rollout-op-restart"]').classes()).toContain('is-active');
    expect(revSignals[0]?.aborted).toBe(false);
    await rollout.find('[data-testid="k8s-rollout-approval-input"]').setValue(APR_UUID);
    await rollout.find('[data-testid="k8s-rollout-restart-btn"]').trigger('click');
    await flushPromises();
    expect(revSignals[0]?.aborted).toBe(true);
    expect(revSignals.length).toBeGreaterThanOrEqual(2);
    rollout.unmount();

    // (P1 #6b) kube-system CronJob routes through K8sExplorerGuardModal with FourEyesApprovalBar
    const exp = mount(K8sResourceExplorerPanel, {
      props: { clusterId: CLUSTER_ID, namespace: 'kube-system', isAdmin: true, isOperatorOrHigher: true, requireFourEyes: true, workspaceId: WS_ID },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await flushPromises();
    await exp.find('[data-testid="k8s-kind-pill-cronjob"]').trigger('click');
    await flushPromises();
    await exp.find('[data-testid="k8s-cronjob-trigger-btn-kube-system-etcd-backup"]').trigger('click');
    await nextTick();
    expect(exp.find('[data-testid="k8s-cronjob-trigger-guard-modal"]').exists()).toBe(true);
    await exp.find('[data-testid="k8s-cronjob-approval-input"]').setValue(APR_UUID);
    await exp.find('[data-testid="k8s-cronjob-trigger-confirm-btn"]').trigger('click');
    await flushPromises();
    expect(cronHeadersList[0]?.get('X-Approval-Request-Id')).toBe(APR_UUID);
    expect(cronHeadersList[0]?.get('X-Step-Up-Token')).toBe('totp-ks-tok');
    exp.unmount();

    // (P2 + P1 #7) K8sLiveYamlDrawer hides 4-Eyes bar for non-Admin Operator in kube-system, and aborts in-flight dry-run diff on close
    const yamlOp = mount(K8sLiveYamlDrawer, {
      props: {
        open: true,
        target: makeExplorerItem({ kind: K8S_OPS_EXPLORER_KIND.CONFIGMAP, namespace: 'kube-system', name: 'coredns' }),
        clusterId: CLUSTER_ID, isAdmin: false, isOperatorOrHigher: true, requireFourEyes: true,
      },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await flushPromises();
    expect(yamlOp.find('[data-testid="k8s-yaml-approval-input"]').exists()).toBe(false);
    await yamlOp.find('[data-testid="k8s-yaml-diff-btn"]').trigger('click');
    await nextTick();
    expect(diffSignal?.aborted).toBe(false);
    await yamlOp.setProps({ open: false });
    await nextTick();
    expect(diffSignal?.aborted).toBe(true);
    yamlOp.unmount();
  });

  it('Live QA Hotfix (Class 1, 2 & 3): WorkloadsView defers Explorer & Helm release fetches until cluster discovery settles, handles /workloads?tab=helm with 0 clusters, isolates workspace switch, and keeps HelmReposPanel status badge non-stretched', async () => {
    const auth = useAuthStore();
    auth.setSession(
      'jwt-m4-hotfix',
      makeProfile({
        workspaces: [
          {
            id: WS_ID,
            slug: 'prod',
            name: 'Prod Cluster',
            role: 'admin',
            governance_mode: GOVERNANCE_MODE.SOLO_DEVOPS,
            active_admin_count: 1,
            require_mfa: false,
          },
          {
            id: WS_ID_B,
            slug: 'empty-ws',
            name: 'Empty Workspace',
            role: 'admin',
            governance_mode: GOVERNANCE_MODE.SOLO_DEVOPS,
            active_admin_count: 1,
            require_mfa: false,
          },
        ],
      }),
    );

    // 1. F5 reload on /workloads?tab=explorer with CLUSTERS == 0 MUST NOT emit /api/v1/workloads/k8s/resources while loading or after settling
    const explorerUrls: string[] = [];
    let resolveWorkloads!: (res: Response) => void;
    let resolveClusters!: (res: Response) => void;

    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = String(input);
      explorerUrls.push(url);
      if (url.startsWith('/api/v1/workloads?') || url === '/api/v1/workloads') {
        return new Promise<Response>((r) => {
          resolveWorkloads = r;
        });
      }
      if (url.includes('/api/v1/clusters')) {
        return new Promise<Response>((r) => {
          resolveClusters = r;
        });
      }
      if (url.includes('/api/v1/workloads/k8s/resources')) {
        return Promise.resolve(
          jsonRes({ error: { code: 'NOT_FOUND', message: 'No Kubernetes cluster configured', request_id: 'r-404' } }, 404),
        );
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-ok' } }));
    });

    const router1 = createAppRouter(createMemoryHistory());
    await router1.push('/workloads?tab=explorer');
    await router1.isReady();

    const viewZero = mount(WorkloadsView, {
      global: { plugins: [router1, ui], stubs: { teleport: true } },
    });
    await nextTick();

    // While loading === true: skeleton shown, Explorer NOT mounted, ZERO /k8s/resources requests
    expect(viewZero.find('[data-testid="wl-explorer-loading"]').exists()).toBe(true);
    expect(viewZero.find('[data-testid="k8s-resource-explorer-panel"]').exists()).toBe(false);
    expect(explorerUrls.some((u) => u.includes('/api/v1/workloads/k8s/resources'))).toBe(false);

    // Resolve with 0 clusters (k8s_configured: false) -> EmptyState shown, still ZERO /k8s/resources requests
    resolveWorkloads(jsonRes({ data: { k8s_configured: false, items: [] }, meta: { request_id: 'r-wl0' } }));
    resolveClusters(jsonRes({ data: [], meta: { request_id: 'r-cl0' } }));
    await flushPromises();

    expect(viewZero.find('[data-testid="wl-explorer-loading"]').exists()).toBe(false);
    expect(viewZero.find('[data-testid="k8s-resource-explorer-panel"]').exists()).toBe(false);
    expect(viewZero.text()).toContain('No Kubernetes Cluster Configured');
    expect(explorerUrls.some((u) => u.includes('/api/v1/workloads/k8s/resources'))).toBe(false);
    viewZero.unmount();

    // 2. F5 reload on /workloads?tab=helm with CLUSTERS == 0 MUST emit ZERO /api/v1/workloads/helm/releases requests
    const helmUrls: string[] = [];
    let resolveHelmWorkloads!: (res: Response) => void;
    let resolveHelmClusters!: (res: Response) => void;

    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = String(input);
      helmUrls.push(url);
      if (url.startsWith('/api/v1/workloads?') || url === '/api/v1/workloads') {
        return new Promise<Response>((r) => {
          resolveHelmWorkloads = r;
        });
      }
      if (url.includes('/api/v1/clusters')) {
        return new Promise<Response>((r) => {
          resolveHelmClusters = r;
        });
      }
      if (url.match(/\/api\/v1\/workloads\/helm\/repos(\?|$)/)) {
        return Promise.resolve(
          jsonRes({
            data: [
              makeHelmRepo({ id: REPO_ID, name: 'ok-repo', last_sync_status: HELM_REPO_SYNC_STATUS.OK }),
              makeHelmRepo({
                id: 'dddddddd-1111-4222-8333-444444444499',
                name: 'broken-repo',
                last_sync_status: HELM_REPO_SYNC_STATUS.ERROR,
                last_sync_error: 'HTTP 502 upstream timeout',
              }),
            ],
            meta: { request_id: 'r-repos', has_more: false },
          }),
        );
      }
      if (url.includes('/api/v1/workloads/helm/releases')) {
        return Promise.resolve(
          jsonRes({ error: { code: 'NOT_FOUND', message: 'No Kubernetes cluster configured', request_id: 'r-h404' } }, 404),
        );
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-ok' } }));
    });

    const router2 = createAppRouter(createMemoryHistory());
    await router2.push('/workloads?tab=helm');
    await router2.isReady();

    const viewHelm = mount(WorkloadsView, {
      global: { plugins: [router2, ui], stubs: { teleport: true } },
    });
    await nextTick();

    // Renders Helm subview loading skeleton without premature /helm/releases request
    expect(viewHelm.find('[data-testid="helm-subview-releases"]').exists()).toBe(true);
    expect(viewHelm.find('[data-testid="helm-releases-loading"]').exists()).toBe(true);
    expect(helmUrls.some((u) => u.includes('/api/v1/workloads/helm/releases'))).toBe(false);

    resolveHelmWorkloads(jsonRes({ data: { k8s_configured: false, items: [] }, meta: { request_id: 'r-hwl0' } }));
    resolveHelmClusters(jsonRes({ data: [], meta: { request_id: 'r-hcl0' } }));
    await flushPromises();

    expect(viewHelm.find('[data-testid="helm-releases-loading"]').exists()).toBe(false);
    expect(viewHelm.text()).toContain('No Kubernetes Cluster Configured');
    expect(helmUrls.some((u) => u.includes('/api/v1/workloads/helm/releases'))).toBe(false);

    // Repositories & Catalog stays accessible with 0 clusters and status badges carry compact sync-status-badge class
    await viewHelm.find('[data-testid="helm-subview-repos"]').trigger('click');
    await flushPromises();
    const okBadge = viewHelm.find(`[data-testid="helm-repo-sync-status-${REPO_ID}"]`);
    const errBadge = viewHelm.find('[data-testid="helm-repo-sync-status-dddddddd-1111-4222-8333-444444444499"]');
    expect(okBadge.exists()).toBe(true);
    expect(okBadge.classes()).toContain('sync-status-badge');
    expect(okBadge.classes()).toContain('badge-teal');
    expect(okBadge.text().trim()).toBe('ok');
    expect(errBadge.exists()).toBe(true);
    expect(errBadge.classes()).toContain('sync-status-badge');
    expect(errBadge.classes()).toContain('badge-rose');
    expect(errBadge.text().trim()).toBe('error');
    viewHelm.unmount();

    // 3. Class 3 Concurrency / Workspace Switch: WS A (k8s_configured: true) -> WS B (0 clusters) emits ZERO /k8s/resources for WS B
    const wsResourceCalls: Array<{ ws: string | null; url: string }> = [];
    let resolveWsBWorkloads!: (res: Response) => void;
    let resolveWsBClusters!: (res: Response) => void;

    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = String(input);
      const wsHeader = new Headers(init?.headers).get('X-Workspace-Id');
      if (url.includes('/api/v1/workloads/k8s/resources')) {
        wsResourceCalls.push({ ws: wsHeader, url });
        return Promise.resolve(jsonRes({ data: { cluster_id: CLUSTER_ID, kind: 'pod', items: [] }, meta: { request_id: 'r-res' } }));
      }
      if (url.startsWith('/api/v1/workloads?') || url === '/api/v1/workloads') {
        if (wsHeader === WS_ID_B) {
          return new Promise<Response>((r) => {
            resolveWsBWorkloads = r;
          });
        }
        return Promise.resolve(jsonRes({ data: { k8s_configured: true, items: [] }, meta: { request_id: 'r-wla' } }));
      }
      if (url.includes('/api/v1/clusters')) {
        if (wsHeader === WS_ID_B) {
          return new Promise<Response>((r) => {
            resolveWsBClusters = r;
          });
        }
        return Promise.resolve(jsonRes({ data: [makeCluster()], meta: { request_id: 'r-cla' } }));
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-ok' } }));
    });

    const router3 = createAppRouter(createMemoryHistory());
    await router3.push('/workloads?tab=explorer');
    await router3.isReady();

    const viewSwitch = mount(WorkloadsView, {
      global: { plugins: [router3, ui], stubs: { teleport: true } },
    });
    await flushPromises();

    // WS A loaded with k8s_configured: true -> Explorer mounted & fetched for WS A
    expect(viewSwitch.find('[data-testid="k8s-resource-explorer-panel"]').exists()).toBe(true);
    expect(wsResourceCalls.some((c) => c.ws === WS_ID)).toBe(true);

    // Switch to WS B (0 clusters, pending) -> Explorer unmounts immediately, ZERO /k8s/resources call for WS B
    auth.setWorkspaceId(WS_ID_B);
    await nextTick();
    expect(viewSwitch.find('[data-testid="wl-explorer-loading"]').exists()).toBe(true);
    expect(viewSwitch.find('[data-testid="k8s-resource-explorer-panel"]').exists()).toBe(false);

    resolveWsBWorkloads(jsonRes({ data: { k8s_configured: false, items: [] }, meta: { request_id: 'r-wlb' } }));
    resolveWsBClusters(jsonRes({ data: [], meta: { request_id: 'r-clb' } }));
    await flushPromises();

    expect(viewSwitch.find('[data-testid="k8s-resource-explorer-panel"]').exists()).toBe(false);
    expect(viewSwitch.text()).toContain('No Kubernetes Cluster Configured');
    expect(wsResourceCalls.some((c) => c.ws === WS_ID_B)).toBe(false);
    viewSwitch.unmount();
  });
});
