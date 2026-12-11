import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { nextTick } from 'vue';
import ui from '@nuxt/ui/vue-plugin';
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
  HELM_REPO_AUTH_KIND,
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
  type K8sNodeDrainResponse,
  type K8sWorkloadRevisionDto,
} from '@/api/k8sOps';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import K8sLiveYamlDrawer from '@/components/workloads/K8sLiveYamlDrawer.vue';
import K8sSecretInspectorDrawer from '@/components/workloads/K8sSecretInspectorDrawer.vue';
import K8sRolloutDrawer from '@/components/workloads/K8sRolloutDrawer.vue';
import K8sNodeDrainModal from '@/components/workloads/K8sNodeDrainModal.vue';
import K8sResourceExplorerPanel from '@/components/workloads/K8sResourceExplorerPanel.vue';
import {
  APR_UUID,
  CLUSTER_ID,
  REPO_ID,
  WS_ID,
  jsonRes,
  makeExplorerItem,
  makeProfile,
} from './helpers/stage5M4Fixtures';

describe('Stage 5 M4 Wave 4C — K8s Live YAML, Secret Inspector, Rollout & Node Drain (Real-JSDOM)', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    const auth = useAuthStore();
    auth.setSession('jwt-m4-solo', makeProfile());
  });

  afterEach(() => {
    vi.restoreAllMocks();
    document.body.innerHTML = '';
  });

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
});
