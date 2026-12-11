import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { nextTick } from 'vue';
import ui from '@nuxt/ui/vue-plugin';
import { GOVERNANCE_MODE, SOLO_DIRECT_CONFIRMATION_TOKEN } from '@/api/governance';
import {
  DEPLOY_APP_STATUS,
  DEPLOY_BUILD_KIND,
  DEPLOY_HEALTHCHECK_KIND,
  DEPLOY_RELEASE_STATUS,
  DEPLOY_SLOT,
  DEPLOY_TRIGGER_KIND,
  buildDeployAppCreateApprovalPayload,
  buildDeployAppUpdateApprovalPayload,
  buildDeployRollbackApprovalPayload,
  buildDeployTriggerApprovalPayload,
  isPrivilegedDeployConfig,
  type DeployAppDto,
  type DeployReleaseDto,
  type DeployRuntimeContainerDto,
} from '@/api/deployApps';
import type { HostSummaryDto } from '@/api/hosts';
import {
  NGINX_LAYOUT,
  buildNginxCertbotApprovalPayload,
  buildNginxWizardApplyApprovalPayload,
} from '@/api/sysops';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore, type AuthUserProfile } from '@/stores/authStore';
import DeployAppModal from '@/components/automation/DeployAppModal.vue';
import DeployAppDetailDrawer from '@/components/automation/DeployAppDetailDrawer.vue';
import GitDeployAppsPanel from '@/components/automation/GitDeployAppsPanel.vue';
import ScriptRunnerPanel from '@/components/automation/ScriptRunnerPanel.vue';
import HostNginxVhostModal from '@/components/hosts/sysops/HostNginxVhostModal.vue';
import HostCertbotModal from '@/components/hosts/sysops/HostCertbotModal.vue';
import HostPackagesPanel from '@/components/hosts/sysops/HostPackagesPanel.vue';
import HostSystemdDrawer from '@/components/hosts/HostSystemdDrawer.vue';
import ImagesRegistriesTab from '@/components/workloads/ImagesRegistriesTab.vue';

const WS_ID = 'aaaa1111-2222-4333-8444-555555555501';
const NODE_ID = 'bbbb1111-2222-4333-8444-555555555501';
const APP_ID = 'dddd1111-2222-4333-8444-555555555501';
const REL_ID = 'eeee1111-2222-4333-8444-555555555501';
const RUN_ID = 'ffff1111-2222-4333-8444-555555555501';

const jsonRes = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });

function sseRes(blocks: string[]): Response {
  const enc = new TextEncoder();
  let idx = 0;
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (idx < blocks.length) {
        controller.enqueue(enc.encode(blocks[idx++]));
      } else {
        controller.close();
      }
    },
  });
  return new Response(stream, {
    status: 200,
    headers: { 'Content-Type': 'text/event-stream; charset=utf-8' },
  });
}

function makeProfile(overrides: Partial<AuthUserProfile> = {}): AuthUserProfile {
  const role = overrides.role ?? 'admin';
  const governance_mode = overrides.governance_mode ?? GOVERNANCE_MODE.SOLO_DEVOPS;
  return {
    id: 'u-t3a-admin',
    email: 'ops@example.com',
    display_name: 'Track 3A Admin',
    role,
    workspace_id: WS_ID,
    totp_enabled: false,
    is_superadmin: false,
    governance_mode,
    active_admin_count: 1,
    require_mfa: false,
    workspaces: [
      {
        id: WS_ID,
        slug: 'prod',
        name: 'Prod Workspace',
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
    hostname: 'edge-docker-01',
    runtime_kind: 'docker',
    status: 'online',
    agent_version: '0.11.0',
    os_arch: 'linux/amd64',
    host_shell_enabled: false,
    script_runner_enabled: true,
    sysops_enabled: true,
    last_heartbeat_at: '2026-12-11T08:00:00Z',
    checked_at: '2026-12-11T08:00:00Z',
    metadata: {},
    tunnel_connected: true,
    tunnel_rtt_ms: 8,
    dropped_logs_total: 0,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-11T08:00:00Z',
    ...overrides,
  };
}

function makeApp(overrides: Partial<DeployAppDto> = {}): DeployAppDto {
  return {
    id: APP_ID,
    workspace_id: WS_ID,
    name: 'Payments API',
    slug: 'payments-api',
    build_kind: DEPLOY_BUILD_KIND.DOCKERFILE,
    node_id: NODE_ID,
    cluster_id: null,
    k8s_namespace: null,
    repo_url: 'https://example.com/org/payments.git',
    branch: 'main',
    git_username: null,
    dockerfile_path: 'Dockerfile',
    compose_path: null,
    manifest_path: null,
    build_context_dir: '.',
    target_port: 8080,
    host_port: null,
    public_domain: 'pay.example.com',
    allow_bind_mounts: false,
    auto_deploy: true,
    require_approval: false,
    has_deploy_token: false,
    deploy_token_key_version: 1,
    webhook_secret_key_version: 1,
    webhook_url_path: `/api/v1/deploy/webhooks/${WS_ID}/${APP_ID}`,
    active_release_id: REL_ID,
    last_status: DEPLOY_APP_STATUS.SUCCEEDED,
    last_commit_sha: 'abcdef1234567890abcdef1234567890abcdef12',
    last_deployed_at: '2026-12-11T08:00:00Z',
    last_webhook_at: null,
    created_by: 'u-t3a-admin',
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-11T08:00:00Z',
    healthcheck_kind: DEPLOY_HEALTHCHECK_KIND.HTTP,
    healthcheck_path: '/healthz',
    healthcheck_timeout_secs: 20,
    nginx_auto_proxy: true,
    active_slot: DEPLOY_SLOT.GREEN,
    active_upstream_port: 41234,
    nginx_vhost_filename: 'k8sagents-app-payments-api.conf',
    memory_mb: 512,
    cpu_millicores: 1000,
    docker_network: 'app-net',
    volume_bindings: [{ source: 'payments-data', target: '/data', read_only: false }],
    allow_existing_volumes: true,
    ...overrides,
  };
}

function makeRelease(overrides: Partial<DeployReleaseDto> = {}): DeployReleaseDto {
  return {
    id: REL_ID,
    workspace_id: WS_ID,
    app_id: APP_ID,
    release_number: 4,
    trigger_kind: DEPLOY_TRIGGER_KIND.MANUAL,
    status: DEPLOY_RELEASE_STATUS.BUILDING,
    branch: 'main',
    commit_sha: 'abcdef1234567890abcdef1234567890abcdef12',
    image_tag: 'k8sagents-app-payments-api:abcdef12',
    rollback_from_release_id: null,
    has_log: true,
    log_truncated: false,
    error_message: null,
    duration_ms: null,
    triggered_by: 'u-t3a-admin',
    started_at: '2026-12-11T08:00:00Z',
    finished_at: null,
    ...overrides,
  };
}

describe('Stage 6 Track 3A Wave 3A-3 — Live Streaming, Blue-Green Deploy & Nginx Wizard + Certbot UI', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    const auth = useAuthStore();
    auth.setSession('jwt-t3a-admin', makeProfile());
    document.body.innerHTML = '';
  });

  afterEach(() => {
    vi.restoreAllMocks();
    document.body.innerHTML = '';
  });

  it('T1: DeployAppModal configures Blue-Green healthcheck, nginx_auto_proxy, limits, network, and volumes with fail-closed validation and clear_* flags on edit', async () => {
    const appStore = useAppStore();
    const stepUpSpy = vi.spyOn(appStore, 'requestStepUp').mockResolvedValue(SOLO_DIRECT_CONFIRMATION_TOKEN);

    let capturedBody: Record<string, unknown> | null = null;
    let capturedEditBody: Record<string, unknown> | null = null;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes('/api/v1/deploy/apps') && init?.method === 'POST') {
        capturedBody = JSON.parse(String(init.body ?? '{}')) as Record<string, unknown>;
        return jsonRes({ data: makeApp(), meta: { request_id: 'cr-bg' } }, 201);
      }
      if (url.includes(`/api/v1/deploy/apps/${APP_ID}`) && init?.method === 'PUT') {
        capturedEditBody = JSON.parse(String(init.body ?? '{}')) as Record<string, unknown>;
        return jsonRes({ data: makeApp({ memory_mb: null, cpu_millicores: null, docker_network: null }), meta: { request_id: 'ed-bg' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'def' } });
    });

    // Governance parity check with Wave 3A-2 deploy/mod.rs & deploy/spec.rs
    expect(isPrivilegedDeployConfig({ nginx_auto_proxy: true })).toBe(true);
    expect(isPrivilegedDeployConfig({ allow_existing_volumes: true })).toBe(true);
    expect(isPrivilegedDeployConfig({ host_port: 80 })).toBe(true);
    expect(isPrivilegedDeployConfig({ host_port: 8080 })).toBe(false);
    expect(
      buildDeployAppCreateApprovalPayload({
        slug: 'payments-api',
        build_kind: DEPLOY_BUILD_KIND.DOCKERFILE,
        node_id: NODE_ID,
        repo_url: 'https://example.com/org/payments.git',
        allow_existing_volumes: true,
        nginx_auto_proxy: true,
        public_domain: 'pay.example.com',
        volume_bindings: [{ source: 'payments-data', target: '/data', read_only: false }],
      }),
    ).toMatchObject({
      allow_existing_volumes: true,
      nginx_auto_proxy: true,
      public_domain: 'pay.example.com',
      volume_bindings: [{ source: 'payments-data', target: '/data', read_only: false }],
    });
    expect(buildDeployTriggerApprovalPayload(makeApp())).toMatchObject({
      allow_existing_volumes: true,
      nginx_auto_proxy: true,
      public_domain: 'pay.example.com',
    });
    expect(buildDeployRollbackApprovalPayload(makeApp(), makeRelease())).toMatchObject({
      allow_existing_volumes: true,
      nginx_auto_proxy: true,
      public_domain: 'pay.example.com',
    });

    const modal = mount(DeployAppModal, {
      props: { open: true, app: null, hosts: [makeHost()], clusters: [] },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    const setInput = (sel: string, val: string) => {
      const el = document.body.querySelector<HTMLInputElement | HTMLSelectElement>(sel)!;
      expect(el, `missing selector ${sel}`).toBeTruthy();
      el.value = val;
      el.dispatchEvent(new Event(el.tagName === 'SELECT' ? 'change' : 'input'));
    };
    const setCheck = (sel: string, checked: boolean) => {
      const el = document.body.querySelector<HTMLInputElement>(sel)!;
      expect(el, `missing checkbox ${sel}`).toBeTruthy();
      el.checked = checked;
      el.dispatchEvent(new Event('change'));
    };

    setInput('[data-testid="deploy-app-name-input"]', 'Payments API');
    setInput('[data-testid="deploy-app-repo-input"]', 'https://example.com/org/payments.git');
    setInput('[data-testid="deploy-app-target-port-input"]', '8080');

    // Enable nginx_auto_proxy without public_domain -> must show validation error
    setCheck('[data-testid="deploy-nginx-auto-proxy-toggle"]', true);
    await nextTick();
    expect(document.body.querySelector('[data-testid="deploy-app-validation-hint"]')?.textContent).toContain(
      'Public domain',
    );
    expect(document.body.querySelector<HTMLButtonElement>('[data-testid="deploy-app-save-btn"]')?.disabled).toBe(true);

    // Fill public_domain + HTTP healthcheck + resource limits + network + volume binding
    setInput('[data-testid="deploy-app-domain-input"]', 'pay.example.com');
    setInput('[data-testid="deploy-hc-kind-select"]', DEPLOY_HEALTHCHECK_KIND.HTTP);
    setInput('[data-testid="deploy-hc-path-input"]', '/readyz');
    setInput('[data-testid="deploy-hc-timeout-input"]', '25');
    setInput('[data-testid="deploy-memory-mb-input"]', '512');
    setInput('[data-testid="deploy-cpu-mcores-input"]', '1000');
    setInput('[data-testid="deploy-docker-network-input"]', 'app-net');

    document.body.querySelector<HTMLButtonElement>('[data-testid="deploy-add-volume-btn"]')!.click();
    await nextTick();
    setInput('[data-testid="deploy-vol-source-0"]', 'payments-data');
    setInput('[data-testid="deploy-vol-target-0"]', '/data');
    setCheck('[data-testid="deploy-allow-existing-volumes-checkbox"]', true);
    await nextTick();

    const saveBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="deploy-app-save-btn"]')!;
    expect(saveBtn.disabled).toBe(false);
    saveBtn.click();
    await flushPromises();

    expect(stepUpSpy).toHaveBeenCalledTimes(1);
    expect(capturedBody).toMatchObject({
      slug: 'payments-api',
      target_port: 8080,
      public_domain: 'pay.example.com',
      nginx_auto_proxy: true,
      healthcheck_kind: 'http',
      healthcheck_path: '/readyz',
      healthcheck_timeout_secs: 25,
      memory_mb: 512,
      cpu_millicores: 1000,
      docker_network: 'app-net',
      volume_bindings: [{ source: 'payments-data', target: '/data', read_only: false }],
      allow_existing_volumes: true,
    });
    modal.unmount();

    // Edit mode: clearing memory_mb / cpu_millicores / docker_network sends clear_* flags
    const editModal = mount(DeployAppModal, {
      props: { open: true, app: makeApp(), hosts: [makeHost()], clusters: [] },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    setInput('[data-testid="deploy-memory-mb-input"]', '');
    setInput('[data-testid="deploy-cpu-mcores-input"]', '');
    setInput('[data-testid="deploy-docker-network-input"]', '');
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="deploy-app-save-btn"]')!.click();
    await flushPromises();
    expect(capturedEditBody).toMatchObject({
      clear_memory_mb: true,
      clear_cpu_millicores: true,
      clear_docker_network: true,
    });
    expect('memory_mb' in (capturedEditBody ?? {})).toBe(false);
    editModal.unmount();
  });

  it('T2: DeployAppDetailDrawer streams live build phases + logs, cancels build, displays Blue/Green slot badge, and renders DeployRuntimePanel', async () => {
    let cancelCalls = 0;
    let streamHoldReject: ((e: unknown) => void) | null = null;
    let streamCallNum = 0;

    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes(`/api/v1/deploy/apps/${APP_ID}/releases/${REL_ID}/stream`)) {
        streamCallNum += 1;
        if (streamCallNum === 1) {
          return Promise.resolve(
            sseRes([
              'event: phase\ndata: {"seq":1,"phase":"clone","message":"Cloning main"}\n\n',
              'event: phase\ndata: {"seq":2,"phase":"build","message":"Building image"}\n\n',
              'event: log\ndata: {"seq":3,"fd":"stdout","data":"Step 1/4 : FROM alpine:3.20\\n"}\n\n',
              'event: phase\ndata: {"seq":4,"phase":"healthcheck","message":"Probing /healthz"}\n\n',
              'event: phase\ndata: {"seq":5,"phase":"proxy_cutover","message":"Cutting over Nginx to green"}\n\n',
              'event: done\ndata: {"seq":6,"exit_code":0,"summary_json":{"slot":"green","upstream_port":41234}}\n\n',
            ]),
          );
        }
        return new Promise<Response>((_res, rej) => {
          streamHoldReject = rej;
          init?.signal?.addEventListener('abort', () => rej(new DOMException('Aborted', 'AbortError')));
        });
      }
      if (url.includes(`/api/v1/deploy/apps/${APP_ID}/releases/${REL_ID}/cancel`) && method === 'POST') {
        cancelCalls += 1;
        streamHoldReject?.(new DOMException('Aborted', 'AbortError'));
        return Promise.resolve(jsonRes({ data: makeRelease({ status: DEPLOY_RELEASE_STATUS.CANCELLED }), meta: { request_id: 'cn' } }));
      }
      if (url.includes(`/api/v1/deploy/apps/${APP_ID}/runtime`)) {
        return Promise.resolve(
          jsonRes({
            data: {
              app_id: APP_ID,
              slug: 'payments-api',
              active_slot: 'green',
              active_upstream_port: 41234,
              nginx_vhost_filename: 'k8sagents-app-payments-api.conf',
              containers: [
                {
                  id: 'ctr-green-1',
                  names: ['/k8sagents-app-payments-api-green'],
                  image: 'k8sagents-app-payments-api:abcdef12',
                  state: 'running',
                  status: 'Up 3 minutes (healthy)',
                  ports: ['127.0.0.1:41234->8080/tcp'],
                  created_at: '2026-12-11T07:57:00Z',
                  labels: {
                    'com.k8sagents.git_deploy.slug': 'payments-api',
                    'com.k8sagents.git_deploy.slot': 'green',
                  },
                },
              ],
            },
            meta: { request_id: 'rt' },
          }),
        );
      }
      if (url.includes(`/api/v1/deploy/apps/${APP_ID}/releases`) && method === 'GET') {
        return Promise.resolve(jsonRes({ data: [makeRelease()], meta: { request_id: 'rels' } }));
      }
      if (url.includes(`/api/v1/deploy/apps/${APP_ID}/env`)) {
        return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'env' } }));
      }
      if (url.endsWith(`/api/v1/deploy/apps/${APP_ID}`) && method === 'GET') {
        return Promise.resolve(jsonRes({ data: makeApp(), meta: { request_id: 'app' } }));
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'def' } }));
    });

    const drawer = mount(DeployAppDetailDrawer, {
      props: {
        open: true,
        app: makeApp(),
        workspaceId: WS_ID,
        isAdmin: true,
        isOperatorOrHigher: true,
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // Active Blue/Green slot badge visible
    expect(document.body.querySelector('[data-testid="deploy-active-slot-badge"]')?.textContent).toContain('GREEN');
    expect(document.body.querySelector('[data-testid="deploy-active-slot-badge"]')?.textContent).toContain('41234');

    // Phase step pills & live SSE log output rendered
    expect(document.body.querySelector('[data-testid="deploy-phase-pill-clone"]')).toBeTruthy();
    expect(document.body.querySelector('[data-testid="deploy-phase-pill-proxy_cutover"]')).toBeTruthy();
    expect(document.body.querySelector('[data-testid="deploy-build-log-pane"]')?.textContent).toContain(
      'Step 1/4 : FROM alpine:3.20',
    );

    // Live Cancel button calls POST .../cancel
    const cancelBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="drawer-cancel-release-btn"]');
    expect(cancelBtn).toBeTruthy();
    cancelBtn!.click();
    await flushPromises();
    expect(cancelCalls).toBe(1);

    // Runtime subtab renders live container table from GET /runtime (DockerContainerSummary wire shape)
    document.body.querySelector<HTMLButtonElement>('[data-testid="deploy-subtab-runtime"]')!.click();
    await flushPromises();
    const runtimePanel = document.body.querySelector('[data-testid="deploy-runtime-panel"]');
    expect(runtimePanel).toBeTruthy();
    expect(runtimePanel?.textContent).toContain('k8sagents-app-payments-api-green');
    expect(runtimePanel?.textContent).not.toContain('/k8sagents-app-payments-api-green');
    expect(runtimePanel?.textContent).toContain('GREEN');
    expect(runtimePanel?.textContent).toContain('41234');

    drawer.unmount();
  });

  it('T3: GitDeployAppsPanel delete teardown confirmation sends teardown_runtime=true&remove_nginx_vhost=true', async () => {
    const appStore = useAppStore();
    vi.spyOn(appStore, 'requestStepUp').mockResolvedValue(SOLO_DIRECT_CONFIRMATION_TOKEN);

    let capturedDeleteUrl = '';
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes(`/api/v1/deploy/apps/${APP_ID}`) && method === 'DELETE') {
        capturedDeleteUrl = url;
        return jsonRes({
          data: {
            deleted: true,
            id: APP_ID,
            teardown: { removed_containers: 2, removed_nginx_vhost: true, warnings: [] },
          },
          meta: { request_id: 'del' },
        });
      }
      if (url.includes('/api/v1/deploy/apps') && method === 'GET') {
        return jsonRes({ data: [makeApp()], meta: { request_id: 'ls' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'def' } });
    });

    const panel = mount(GitDeployAppsPanel, {
      props: { hosts: [makeHost()], isAdmin: true, isOperatorOrHigher: true, workspaceId: WS_ID },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // Clicking Delete opens teardown confirmation card
    await panel.find(`[data-testid="delete-deploy-app-${APP_ID}"]`).trigger('click');
    await nextTick();
    const teardownChk = panel.find<HTMLInputElement>('[data-testid="deploy-delete-teardown-checkbox"]');
    const removeVhostChk = panel.find<HTMLInputElement>('[data-testid="deploy-delete-remove-nginx-checkbox"]');
    expect(teardownChk.exists()).toBe(true);
    expect(removeVhostChk.exists()).toBe(true);

    await teardownChk.setValue(true);
    await removeVhostChk.setValue(true);
    await panel.find('[data-testid="deploy-delete-confirm-btn"]').trigger('click');
    await flushPromises();

    expect(capturedDeleteUrl).toContain('teardown_runtime=true');
    expect(capturedDeleteUrl).toContain('remove_nginx_vhost=true');
    expect(panel.text()).toContain('removed 2 container(s) + Nginx vhost');
    panel.unmount();
  });

  it('T4: HostNginxVhostModal defaults to Reverse Proxy Wizard, previews config, issues Certbot TLS (handling 403 AGENT_ALLOW_CERTBOT & auto-filling paths), and applies wizard vhost', async () => {
    const appStore = useAppStore();
    vi.spyOn(appStore, 'requestStepUp').mockResolvedValue(SOLO_DIRECT_CONFIRMATION_TOKEN);

    let previewPayload: Record<string, unknown> | null = null;
    let applyPayload: Record<string, unknown> | null = null;
    let certbotCalls = 0;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith(`/api/v1/hosts/${NODE_ID}/nginx/wizard/preview`) && init?.method === 'POST') {
        previewPayload = JSON.parse(String(init.body ?? '{}')) as Record<string, unknown>;
        return jsonRes({
          data: {
            vhost_filename: 'app.conf',
            content: 'server {\n    listen 443 ssl http2;\n    server_name app.example.com;\n}\n',
            sha256: 'c'.repeat(64),
          },
          meta: { request_id: 'prev' },
        });
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_ID}/nginx/certbot`) && init?.method === 'POST') {
        certbotCalls += 1;
        if (certbotCalls === 1) {
          return jsonRes(
            {
              error: {
                code: 'FORBIDDEN',
                message: 'certbot TLS issuance is disabled (AGENT_ALLOW_CERTBOT is false)',
                request_id: 'cb-403',
              },
            },
            403,
          );
        }
        return jsonRes({
          data: {
            domain: 'app.example.com',
            cert_path: '/etc/letsencrypt/live/app.example.com/fullchain.pem',
            key_path: '/etc/letsencrypt/live/app.example.com/privkey.pem',
            output: 'Successfully received certificate.',
            renewed: false,
          },
          meta: { request_id: 'cb-ok' },
        });
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_ID}/nginx/wizard/apply`) && init?.method === 'POST') {
        applyPayload = JSON.parse(String(init.body ?? '{}')) as Record<string, unknown>;
        return jsonRes({
          data: {
            revision_id: 'rev-1',
            revision_num: 1,
            revision_change_kind: 'apply',
            applied: {
              name: 'app.conf',
              layout: 'conf_d',
              path: '/etc/nginx/conf.d/app.conf',
              enabled: true,
              change_kind: 'create',
              sha256: 'a'.repeat(64),
              bytes_written: 120,
              test_output: 'syntax is ok',
              reloaded: true,
              applied_at: '2026-12-11T08:10:00Z',
            },
          },
          meta: { request_id: 'app-ok' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'def' } });
    });

    const modal = mount(HostNginxVhostModal, {
      props: {
        open: true,
        nodeId: NODE_ID,
        hostname: 'edge-docker-01',
        defaultLayout: NGINX_LAYOUT.CONF_D,
        editingVhost: null,
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // Defaults to Reverse Proxy Wizard for new vhosts
    expect(document.body.querySelector('[data-testid="nginx-wizard-form"]')).toBeTruthy();

    const setIn = (sel: string, val: string) => {
      const el = document.body.querySelector<HTMLInputElement>(sel)!;
      expect(el, `missing ${sel}`).toBeTruthy();
      el.value = val;
      el.dispatchEvent(new Event('input'));
    };
    const setChk = (sel: string, checked: boolean) => {
      const el = document.body.querySelector<HTMLInputElement>(sel)!;
      expect(el, `missing ${sel}`).toBeTruthy();
      el.checked = checked;
      el.dispatchEvent(new Event('change'));
    };

    setIn('[data-testid="nginx-wizard-filename-input"]', 'app.conf');
    setIn('[data-testid="nginx-wizard-domains-input"]', 'app.example.com, www.example.com');
    setIn('[data-testid="nginx-wizard-upstream-input"]', 'http://example.com:3000');
    setChk('[data-testid="nginx-wizard-websocket-toggle"]', true);
    setChk('[data-testid="nginx-wizard-tls-toggle"]', true);
    setChk('[data-testid="nginx-wizard-https-redirect-toggle"]', true);
    setIn('[data-testid="nginx-wizard-rate-limit-input"]', '50');
    await nextTick();

    // Open Certbot modal from Wizard -> test 403 fail-closed guidance then success auto-fill!
    document.body.querySelector<HTMLButtonElement>('[data-testid="nginx-wizard-open-certbot-btn"]')!.click();
    await nextTick();
    expect(document.body.querySelector('[data-testid="host-certbot-modal"]')).toBeTruthy();
    setIn('[data-testid="certbot-email-input"]', 'ops@example.com');
    setChk('[data-testid="certbot-staging-toggle"]', true);
    await nextTick();

    document.body.querySelector<HTMLButtonElement>('[data-testid="certbot-issue-btn"]')!.click();
    await flushPromises();
    expect(document.body.querySelector('[data-testid="certbot-disabled-guidance"]')?.textContent).toContain(
      'AGENT_ALLOW_CERTBOT',
    );

    // Retry -> succeeds & auto-fills ssl_cert_path / ssl_key_path in wizard!
    document.body.querySelector<HTMLButtonElement>('[data-testid="certbot-issue-btn"]')!.click();
    await flushPromises();
    expect(document.body.querySelector<HTMLInputElement>('[data-testid="nginx-wizard-cert-path-input"]')?.value).toBe(
      '/etc/letsencrypt/live/app.example.com/fullchain.pem',
    );
    expect(document.body.querySelector<HTMLInputElement>('[data-testid="nginx-wizard-key-path-input"]')?.value).toBe(
      '/etc/letsencrypt/live/app.example.com/privkey.pem',
    );

    // Preview Rendered Config
    document.body.querySelector<HTMLButtonElement>('[data-testid="nginx-wizard-preview-btn"]')!.click();
    await flushPromises();
    expect(previewPayload).toMatchObject({
      vhost_filename: 'app.conf',
      server_names: ['app.example.com', 'www.example.com'],
      upstream_url: 'http://example.com:3000',
      enable_websocket: true,
      enable_tls: true,
      force_https_redirect: true,
      rate_limit_rps: 50,
    });
    expect(document.body.querySelector('[data-testid="nginx-wizard-preview-output"]')?.textContent).toContain(
      'listen 443 ssl http2;',
    );

    // Apply Wizard Vhost — strict NginxReverseProxySpec (deny_unknown_fields: NO layout/enabled/expected_sha256)
    document.body.querySelector<HTMLButtonElement>('[data-testid="nginx-wizard-apply-btn"]')!.click();
    await flushPromises();
    expect(applyPayload).toMatchObject({
      vhost_filename: 'app.conf',
      ssl_cert_path: '/etc/letsencrypt/live/app.example.com/fullchain.pem',
      ssl_key_path: '/etc/letsencrypt/live/app.example.com/privkey.pem',
    });
    expect('layout' in (applyPayload ?? {})).toBe(false);
    expect('enabled' in (applyPayload ?? {})).toBe(false);
    expect('expected_sha256' in (applyPayload ?? {})).toBe(false);
    expect(modal.emitted('saved')).toHaveLength(1);
    modal.unmount();

    // 4-Eyes approval payload parity with Wave 3A-2 sysops/certbot.rs
    expect(
      buildNginxWizardApplyApprovalPayload(
        NODE_ID,
        {
          vhost_filename: 'app.conf',
          server_names: ['app.example.com'],
          upstream_url: 'http://example.com:3000',
          enable_websocket: true,
          client_max_body_size_mb: 64,
          force_https_redirect: true,
          enable_tls: true,
          extra_security_headers: true,
        },
        'c'.repeat(64),
      ),
    ).toEqual({
      op: 'wizard_apply',
      node_id: NODE_ID,
      name: 'app.conf',
      server_names: ['app.example.com'],
      upstream_url: 'http://example.com:3000',
      enable_tls: true,
      content_sha256: 'c'.repeat(64),
    });
    expect(
      buildNginxCertbotApprovalPayload(NODE_ID, {
        domain: 'App.Example.com',
        email: 'ops@example.com',
        staging: true,
      }),
    ).toEqual({
      op: 'certbot_issue',
      node_id: NODE_ID,
      domain: 'app.example.com',
      email: 'ops@example.com',
      staging: true,
    });

    // Standalone Certbot validation check
    const cbWrap = mount(HostCertbotModal, {
      props: { open: true, nodeId: NODE_ID, hostname: 'edge-docker-01', initialDomain: 'bad.localhost' },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();
    expect(document.body.querySelector<HTMLButtonElement>('[data-testid="certbot-issue-btn"]')?.disabled).toBe(true);
    cbWrap.unmount();
  });

  it('T5: Live SSE streaming works for Docker Image Pull progress, APT Upgrade, Script Runner target, and Host Journal follow with AbortController cleanup', async () => {
    const appStore = useAppStore();
    vi.spyOn(appStore, 'requestStepUp').mockResolvedValue(SOLO_DIRECT_CONFIRMATION_TOKEN);

    // 1. Docker Image Pull streaming progress
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes('/api/v1/workloads/docker/images/pull/stream') && init?.method === 'POST') {
        return sseRes([
          'event: phase\ndata: {"seq":1,"phase":"pull","message":"Pulling nginx:1.27-alpine"}\n\n',
          'event: progress\ndata: {"seq":2,"current":5120,"total":10240,"label":"layer-1: Downloading"}\n\n',
          'event: log\ndata: {"seq":3,"fd":"stdout","data":"Digest: sha256:abc123\\n"}\n\n',
          'event: done\ndata: {"seq":4,"exit_code":0,"summary_json":{"id":"sha256:abc123","repo_tags":["nginx:1.27-alpine"],"size_bytes":10240,"created_at":1733054400}}\n\n',
        ]);
      }
      if (url.includes('/api/v1/workloads/docker/images') && (!init?.method || init.method === 'GET')) {
        return jsonRes({ data: { node_id: NODE_ID, items: [] }, meta: { request_id: 'il' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'def' } });
    });

    const imgWrap = mount(ImagesRegistriesTab, {
      props: {
        dockerNodes: [makeHost()],
        registries: [],
        registriesLoading: false,
        registriesError: null,
        isAdmin: true,
        isOperatorOrHigher: true,
        workspaceId: WS_ID,
      },
      global: { plugins: [ui], stubs: { RouterLink: true } },
      attachTo: document.body,
    });
    await flushPromises();
    await imgWrap.find('[data-testid="img-toggle-images"]').trigger('click');
    await flushPromises();
    (imgWrap.vm as unknown as { openPullImage: () => void }).openPullImage();
    await nextTick();
    const imgIn = document.body.querySelector<HTMLInputElement>('[data-testid="pull-image-ref-input"]')!;
    imgIn.value = 'nginx:1.27-alpine';
    imgIn.dispatchEvent(new Event('input'));
    await nextTick();
    document.body
      .querySelector<HTMLFormElement>('[data-testid="pull-image-form"]')!
      .dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    expect(imgWrap.emitted('notice')?.[0]?.[0]).toContain('nginx:1.27-alpine');
    imgWrap.unmount();

    // 2. HostPackagesPanel live APT upgrade stream
    const pkgSnap = {
      checked_at: '2026-12-11T08:00:00Z',
      apt_available: true,
      upgradable: [
        {
          name: 'openssl',
          current_version: '3.0.13-1',
          candidate_version: '3.0.13-4',
          arch: 'amd64',
          suite: 'noble-security',
          is_security: true,
        },
      ],
      total_upgradable: 1,
      security_upgradable: 1,
      truncated: false,
      reboot_required: false,
      reboot_required_pkgs: [],
    };
    const postUpgradeOp = {
      mode: 'security_only',
      upgraded_packages: ['openssl'],
      exit_code: 0,
      duration_ms: 2400,
      output: 'Unpacking openssl (3.0.13-4) ...',
      output_truncated: false,
      reboot_required: false,
      snapshot: { ...pkgSnap, upgradable: [], total_upgradable: 0, security_upgradable: 0 },
    };

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith(`/api/v1/hosts/${NODE_ID}/packages`) && (!init?.method || init.method === 'GET')) {
        return jsonRes({ data: pkgSnap, meta: { request_id: 'pk' } });
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_ID}/packages/upgrade/stream`) && init?.method === 'POST') {
        return sseRes([
          'event: phase\ndata: {"seq":1,"phase":"resolve","message":"Resolving packages"}\n\n',
          'event: log\ndata: {"seq":2,"fd":"stdout","data":"Unpacking openssl (3.0.13-4) ...\\n"}\n\n',
          `event: done\ndata: ${JSON.stringify({ seq: 3, exit_code: 0, summary_json: postUpgradeOp })}\n\n`,
        ]);
      }
      return jsonRes({ data: [], meta: { request_id: 'def' } });
    });

    const pkgWrap = mount(HostPackagesPanel, {
      props: { host: makeHost(), isAdmin: true, workspaceId: WS_ID },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    await pkgWrap.find('[data-testid="pkg-upgrade-security-btn"]').trigger('click');
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="pkg-op-confirm-btn"]')!.click();
    await flushPromises();
    expect(pkgWrap.find('[data-testid="pkg-output-drawer"]').text()).toContain('Unpacking openssl (3.0.13-4)');
    pkgWrap.unmount();

    // 2b. Non-zero exit_code on APT SSE done surfaces error without green success toast
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith(`/api/v1/hosts/${NODE_ID}/packages`) && (!init?.method || init.method === 'GET')) {
        return jsonRes({ data: pkgSnap, meta: { request_id: 'pk2' } });
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_ID}/packages/upgrade/stream`) && init?.method === 'POST') {
        return sseRes([
          'event: log\ndata: {"seq":1,"fd":"stderr","data":"dpkg: error processing package openssl\\n"}\n\n',
          'event: done\ndata: {"seq":2,"exit_code":100}\n\n',
        ]);
      }
      return jsonRes({ data: [], meta: { request_id: 'def' } });
    });
    const pkgFailWrap = mount(HostPackagesPanel, {
      props: { host: makeHost(), isAdmin: true, workspaceId: WS_ID },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    await pkgFailWrap.find('[data-testid="pkg-upgrade-security-btn"]').trigger('click');
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="pkg-op-confirm-btn"]')!.click();
    await flushPromises();
    expect(document.body.querySelector('[data-testid="pkg-op-error"]')?.textContent).toContain('100');
    expect(pkgFailWrap.find('.notice-banner').exists()).toBe(false);
    pkgFailWrap.unmount();

    // 3. HostSystemdDrawer live journal follow + AbortController teardown on close
    let journalStreamSignal: AbortSignal | undefined;
    let journalStreamUrl = '';
    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = String(input);
      if (url.includes(`/api/v1/hosts/${NODE_ID}/systemd/units`)) {
        return Promise.resolve(
          jsonRes({
            data: {
              checked_at: '2026-12-11T08:00:00Z',
              total_matched: 1,
              truncated: false,
              units: [
                {
                  unit: 'docker.service',
                  load_state: 'loaded',
                  active_state: 'active',
                  sub_state: 'running',
                  description: 'Docker Engine',
                  denied: false,
                  mutation_allowed: true,
                },
              ],
            },
            meta: { request_id: 'su' },
          }),
        );
      }
      if (url.includes(`/api/v1/hosts/${NODE_ID}/journal/stream`)) {
        journalStreamUrl = url;
        journalStreamSignal = init?.signal ?? undefined;
        return new Promise<Response>((_res, rej) => {
          init?.signal?.addEventListener('abort', () => rej(new DOMException('Aborted', 'AbortError')));
        });
      }
      if (url.includes(`/api/v1/hosts/${NODE_ID}/journal`)) {
        return Promise.resolve(
          jsonRes({
            data: {
              node_id: NODE_ID,
              hostname: 'edge-docker-01',
              unit: 'docker.service',
              requested_lines: 100,
              lines: ['initial journal line'],
              output: 'initial journal line',
              detail: null,
            },
            meta: { request_id: 'j1' },
          }),
        );
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'def' } }));
    });

    const sysWrap = mount(HostSystemdDrawer, {
      props: { open: true, host: makeHost(), isAdmin: true, isOperatorOrHigher: true },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    document.body.querySelector<HTMLButtonElement>('[data-testid="systemd-journal-docker.service"]')!.click();
    await flushPromises();
    document.body.querySelector<HTMLButtonElement>('[data-testid="systemd-journal-follow-toggle"]')!.click();
    await flushPromises();
    expect(journalStreamUrl).toContain('follow=true');
    expect(journalStreamUrl).toContain('unit=docker.service');
    expect(journalStreamSignal?.aborted).toBe(false);
    await sysWrap.setProps({ open: false });
    await nextTick();
    expect(journalStreamSignal?.aborted).toBe(true);
    sysWrap.unmount();

    // 3b. HostSystemdDrawer keeps LiveStreamTerminal visible when journal stream fails with 403
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes(`/api/v1/hosts/${NODE_ID}/systemd/units`)) {
        return jsonRes({
          data: {
            checked_at: '2026-12-11T08:00:00Z',
            total_matched: 1,
            truncated: false,
            units: [
              {
                unit: 'docker.service',
                load_state: 'loaded',
                active_state: 'active',
                sub_state: 'running',
                description: 'Docker Engine',
                denied: false,
                mutation_allowed: true,
              },
            ],
          },
          meta: { request_id: 'su2' },
        });
      }
      if (url.includes(`/api/v1/hosts/${NODE_ID}/journal/stream`)) {
        return jsonRes(
          { error: { code: 'FORBIDDEN', message: 'journal follow rate limit or unit forbidden', request_id: 'j-403' } },
          403,
        );
      }
      if (url.includes(`/api/v1/hosts/${NODE_ID}/journal`)) {
        return jsonRes({
          data: {
            node_id: NODE_ID,
            hostname: 'edge-docker-01',
            unit: 'docker.service',
            requested_lines: 100,
            lines: ['initial'],
            output: 'initial',
            detail: null,
          },
          meta: { request_id: 'j2' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'def' } });
    });
    const sysErrWrap = mount(HostSystemdDrawer, {
      props: { open: true, host: makeHost(), isAdmin: true, isOperatorOrHigher: true },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    document.body.querySelector<HTMLButtonElement>('[data-testid="systemd-journal-docker.service"]')!.click();
    await flushPromises();
    document.body.querySelector<HTMLButtonElement>('[data-testid="systemd-journal-follow-toggle"]')!.click();
    await flushPromises();
    expect(document.body.querySelector('[data-testid="systemd-journal-live-terminal"]')).toBeTruthy();
    expect(document.body.querySelector('[data-testid="live-stream-error"]')?.textContent).toContain('forbidden');
    sysErrWrap.unmount();

    // 4. ScriptRunnerPanel live target SSE stream
    let scriptStreamUrl = '';
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes(`/api/v1/hosts/${NODE_ID}/scripts/${RUN_ID}/stream`)) {
        scriptStreamUrl = url;
        return sseRes([
          'event: log\ndata: {"seq":1,"fd":"stdout","data":"live-script-line-1\\n"}\n\n',
          'event: done\ndata: {"seq":2,"exit_code":0}\n\n',
        ]);
      }
      if (url.endsWith('/api/v1/automation/scripts/run') && init?.method === 'POST') {
        return jsonRes(
          {
            data: {
              id: RUN_ID,
              workspace_id: WS_ID,
              name: 'Live Check',
              shell: 'bash',
              script_sha256: 'a'.repeat(64),
              timeout_secs: 60,
              status: 'running',
              target_count: 1,
              succeeded_count: 0,
              failed_count: 0,
              owner_replica_id: 'cp-1',
              started_at: '2026-12-11T08:00:00Z',
              script_body: 'echo ok',
              targets: [
                {
                  id: 'tgt-1',
                  run_id: RUN_ID,
                  node_id: NODE_ID,
                  hostname: 'edge-docker-01',
                  status: 'running',
                  stdout_text: '',
                  stderr_text: '',
                  stdout_truncated: false,
                  stderr_truncated: false,
                },
              ],
            },
            meta: { request_id: 'sr' },
          },
          202,
        );
      }
      if (url.includes(`/api/v1/automation/scripts/runs/${RUN_ID}`)) {
        return jsonRes({
          data: {
            id: RUN_ID,
            workspace_id: WS_ID,
            name: 'Live Check',
            shell: 'bash',
            script_sha256: 'a'.repeat(64),
            timeout_secs: 60,
            status: 'succeeded',
            target_count: 1,
            succeeded_count: 1,
            failed_count: 0,
            owner_replica_id: 'cp-1',
            started_at: '2026-12-11T08:00:00Z',
            script_body: 'echo ok',
            targets: [
              {
                id: 'tgt-1',
                run_id: RUN_ID,
                node_id: NODE_ID,
                hostname: 'edge-docker-01',
                status: 'succeeded',
                exit_code: 0,
                stdout_text: 'live-script-line-1\n',
                stderr_text: '',
                stdout_truncated: false,
                stderr_truncated: false,
              },
            ],
          },
          meta: { request_id: 'sr2' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'def' } });
    });

    const srWrap = mount(ScriptRunnerPanel, {
      props: { hosts: [makeHost()], isAdmin: true, workspaceId: WS_ID },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    await srWrap.find('[data-testid="scripts-select-ready-btn"]').trigger('click');
    await srWrap.find('[data-testid="scripts-body-textarea"]').setValue('echo ok');
    await flushPromises();
    await srWrap.find('[data-testid="scripts-run-btn"]').trigger('click');
    await flushPromises();

    expect(scriptStreamUrl).toContain(`/api/v1/hosts/${NODE_ID}/scripts/${RUN_ID}/stream`);
    expect(srWrap.text()).toContain('live-script-line-1');
    srWrap.unmount();
  });

  it('T6: 4-Eyes approval payloads match Wave 3A-2 deploy/spec.rs 1:1 across create, update, trigger, rollback, and DeployAppModal Team 4-Eyes', async () => {
    // 1. DeployRuntimeContainerDto.created_at matches DockerContainerSummary RFC3339 wire type
    const sampleContainer: DeployRuntimeContainerDto = {
      id: 'ctr-rfc3339',
      names: ['/k8sagents-app-payments-api-green'],
      image: 'k8sagents-app-payments-api:abcdef12',
      state: 'running',
      status: 'Up 2 minutes',
      ports: ['127.0.0.1:41234->8080/tcp'],
      created_at: '2026-12-11T08:00:00Z',
    };
    expect(sampleContainer.created_at).toBe('2026-12-11T08:00:00Z');

    // 2. Create payload: includes all 10 Stage 6 conditional fields when non-default + normalizes domain lowercase & network trimmed
    expect(
      buildDeployAppCreateApprovalPayload({
        slug: 'payments-api',
        build_kind: DEPLOY_BUILD_KIND.DOCKERFILE,
        node_id: NODE_ID,
        repo_url: 'https://example.com/org/payments.git',
        target_port: 8080,
        host_port: null,
        allow_bind_mounts: false,
        auto_deploy: true,
        require_approval: false,
        allow_existing_volumes: true,
        nginx_auto_proxy: true,
        public_domain: '  Pay.Example.COM  ',
        volume_bindings: [{ source: ' payments-data ', target: ' /data ', read_only: true }],
        docker_network: '  App-Net  ',
        memory_mb: 512,
        cpu_millicores: 1000,
        healthcheck_kind: DEPLOY_HEALTHCHECK_KIND.HTTP,
        healthcheck_path: ' /readyz ',
        healthcheck_timeout_secs: 30,
      }),
    ).toEqual({
      slug: 'payments-api',
      build_kind: 'dockerfile',
      node_id: NODE_ID,
      cluster_id: null,
      k8s_namespace: null,
      repo_url: 'https://example.com/org/payments.git',
      branch: 'main',
      dockerfile_path: 'Dockerfile',
      compose_path: null,
      manifest_path: null,
      build_context_dir: '.',
      allow_bind_mounts: false,
      auto_deploy: true,
      require_approval: false,
      target_port: 8080,
      host_port: null,
      allow_existing_volumes: true,
      nginx_auto_proxy: true,
      public_domain: 'pay.example.com',
      volume_bindings: [{ source: 'payments-data', target: '/data', read_only: true }],
      docker_network: 'App-Net',
      memory_mb: 512,
      cpu_millicores: 1000,
      healthcheck_kind: 'http',
      healthcheck_path: '/readyz',
      healthcheck_timeout_secs: 30,
    });

    // 3. Create payload: omits ALL 10 Stage 6 keys when at defaults/null/empty/false
    const defaultCreatePayload = buildDeployAppCreateApprovalPayload({
      slug: 'plain-api',
      build_kind: DEPLOY_BUILD_KIND.DOCKERFILE,
      node_id: NODE_ID,
      repo_url: 'https://example.com/org/plain.git',
      allow_existing_volumes: false,
      nginx_auto_proxy: false,
      public_domain: '   ',
      volume_bindings: [],
      docker_network: '   ',
      memory_mb: null,
      cpu_millicores: null,
      healthcheck_kind: DEPLOY_HEALTHCHECK_KIND.TCP,
      healthcheck_path: '/healthz',
      healthcheck_timeout_secs: 15,
    });
    expect(defaultCreatePayload).toEqual({
      slug: 'plain-api',
      build_kind: 'dockerfile',
      node_id: NODE_ID,
      cluster_id: null,
      k8s_namespace: null,
      repo_url: 'https://example.com/org/plain.git',
      branch: 'main',
      dockerfile_path: 'Dockerfile',
      compose_path: null,
      manifest_path: null,
      build_context_dir: '.',
      allow_bind_mounts: false,
      auto_deploy: false,
      require_approval: false,
      target_port: null,
      host_port: null,
    });
    for (const omittedKey of [
      'allow_existing_volumes',
      'nginx_auto_proxy',
      'public_domain',
      'volume_bindings',
      'docker_network',
      'memory_mb',
      'cpu_millicores',
      'healthcheck_kind',
      'healthcheck_path',
      'healthcheck_timeout_secs',
      'clear_memory_mb',
      'clear_cpu_millicores',
      'clear_docker_network',
    ]) {
      expect(omittedKey in defaultCreatePayload).toBe(false);
    }

    // 3b. Standalone public_domain (without nginx_auto_proxy) and healthcheck_kind='container' are still included
    const standaloneDomainPayload = buildDeployAppCreateApprovalPayload({
      slug: 'edge-api',
      build_kind: DEPLOY_BUILD_KIND.DOCKERFILE,
      node_id: NODE_ID,
      repo_url: 'https://example.com/org/edge.git',
      nginx_auto_proxy: false,
      public_domain: 'Edge.Example.COM',
      healthcheck_kind: DEPLOY_HEALTHCHECK_KIND.CONTAINER,
    });
    expect(standaloneDomainPayload.public_domain).toBe('edge.example.com');
    expect(standaloneDomainPayload.healthcheck_kind).toBe('container');
    expect('nginx_auto_proxy' in standaloneDomainPayload).toBe(false);

    // 4. Update payload: binds update-only clear_* flags ONLY when true and omits when false
    const updateWithClears = buildDeployAppUpdateApprovalPayload(
      APP_ID,
      {
        slug: 'payments-api',
        build_kind: DEPLOY_BUILD_KIND.DOCKERFILE,
        node_id: NODE_ID,
        repo_url: 'https://example.com/org/payments.git',
        memory_mb: null,
        cpu_millicores: null,
        docker_network: null,
      },
      {
        clear_memory_mb: true,
        clear_cpu_millicores: true,
        clear_docker_network: true,
      },
    );
    expect(updateWithClears).toEqual({
      app_id: APP_ID,
      slug: 'payments-api',
      build_kind: 'dockerfile',
      node_id: NODE_ID,
      cluster_id: null,
      k8s_namespace: null,
      repo_url: 'https://example.com/org/payments.git',
      branch: 'main',
      dockerfile_path: 'Dockerfile',
      compose_path: null,
      manifest_path: null,
      build_context_dir: '.',
      allow_bind_mounts: false,
      auto_deploy: false,
      require_approval: false,
      target_port: null,
      host_port: null,
      clear_memory_mb: true,
      clear_cpu_millicores: true,
      clear_docker_network: true,
    });
    expect('memory_mb' in updateWithClears).toBe(false);
    expect('cpu_millicores' in updateWithClears).toBe(false);
    expect('docker_network' in updateWithClears).toBe(false);

    const updateWithoutClears = buildDeployAppUpdateApprovalPayload(
      APP_ID,
      {
        slug: 'payments-api',
        build_kind: DEPLOY_BUILD_KIND.DOCKERFILE,
        node_id: NODE_ID,
        repo_url: 'https://example.com/org/payments.git',
      },
      {
        clear_memory_mb: false,
        clear_cpu_millicores: false,
        clear_docker_network: false,
      },
    );
    expect('clear_memory_mb' in updateWithoutClears).toBe(false);
    expect('clear_cpu_millicores' in updateWithoutClears).toBe(false);
    expect('clear_docker_network' in updateWithoutClears).toBe(false);

    // 5. Trigger & Rollback payloads: unconditional target_port/host_port + all 10 Stage 6 fields + exact omission on defaults
    const fullApp = makeApp({
      target_port: 8080,
      host_port: 8443,
      public_domain: '  Pay.Example.COM ',
      healthcheck_kind: DEPLOY_HEALTHCHECK_KIND.HTTP,
      healthcheck_path: '/readyz',
      healthcheck_timeout_secs: 25,
      nginx_auto_proxy: true,
      memory_mb: 512,
      cpu_millicores: 1000,
      docker_network: ' App-Net ',
      volume_bindings: [{ source: 'payments-data', target: '/data', read_only: false }],
      allow_existing_volumes: true,
    });
    const rel = makeRelease();
    expect(buildDeployTriggerApprovalPayload(fullApp, 'main', 'abc123', ['r-b', 'r-a'])).toEqual({
      app_id: APP_ID,
      repo_url: fullApp.repo_url,
      branch: 'main',
      commit_sha: 'abc123',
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
      host_port: 8443,
      registry_ids: ['r-a', 'r-b'],
      allow_existing_volumes: true,
      nginx_auto_proxy: true,
      public_domain: 'pay.example.com',
      volume_bindings: [{ source: 'payments-data', target: '/data', read_only: false }],
      docker_network: 'App-Net',
      memory_mb: 512,
      cpu_millicores: 1000,
      healthcheck_kind: 'http',
      healthcheck_path: '/readyz',
      healthcheck_timeout_secs: 25,
    });
    expect(buildDeployRollbackApprovalPayload(fullApp, rel)).toEqual({
      app_id: APP_ID,
      release_id: REL_ID,
      commit_sha: rel.commit_sha,
      image_tag: rel.image_tag,
      repo_url: fullApp.repo_url,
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
      host_port: 8443,
      allow_existing_volumes: true,
      nginx_auto_proxy: true,
      public_domain: 'pay.example.com',
      volume_bindings: [{ source: 'payments-data', target: '/data', read_only: false }],
      docker_network: 'App-Net',
      memory_mb: 512,
      cpu_millicores: 1000,
      healthcheck_kind: 'http',
      healthcheck_path: '/readyz',
      healthcheck_timeout_secs: 25,
    });

    const defaultApp = makeApp({
      target_port: null,
      host_port: null,
      public_domain: null,
      healthcheck_kind: DEPLOY_HEALTHCHECK_KIND.TCP,
      healthcheck_path: '/healthz',
      healthcheck_timeout_secs: 15,
      nginx_auto_proxy: false,
      memory_mb: null,
      cpu_millicores: null,
      docker_network: null,
      volume_bindings: [],
      allow_existing_volumes: false,
    });
    const defaultTrigger = buildDeployTriggerApprovalPayload(defaultApp);
    expect(defaultTrigger).toEqual({
      app_id: APP_ID,
      repo_url: defaultApp.repo_url,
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
      target_port: null,
      host_port: null,
      registry_ids: [],
    });
    const defaultRollback = buildDeployRollbackApprovalPayload(defaultApp, rel);
    expect(defaultRollback).toEqual({
      app_id: APP_ID,
      release_id: REL_ID,
      commit_sha: rel.commit_sha,
      image_tag: rel.image_tag,
      repo_url: defaultApp.repo_url,
      build_kind: 'dockerfile',
      node_id: NODE_ID,
      cluster_id: null,
      k8s_namespace: null,
      dockerfile_path: 'Dockerfile',
      compose_path: null,
      manifest_path: null,
      build_context_dir: '.',
      allow_bind_mounts: false,
      target_port: null,
      host_port: null,
    });

    // 6. Real-DOM DeployAppModal Team 4-Eyes create & edit approval requests emit exact synced Stage 6 fields & clear_* flags
    const auth = useAuthStore();
    auth.setSession(
      'jwt-t3a-team',
      makeProfile({
        role: 'admin',
        governance_mode: GOVERNANCE_MODE.TEAM_FOUR_EYES,
        active_admin_count: 2,
      }),
    );

    const capturedApprovals: Record<string, unknown>[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes('/api/v1/approvals') && init?.method === 'POST') {
        const body = JSON.parse(String(init.body ?? '{}')) as { payload?: Record<string, unknown> };
        if (body.payload) capturedApprovals.push(body.payload);
        return jsonRes(
          {
            data: { id: 'ffff1111-2222-4333-8444-555555555599', status: 'pending' },
            meta: { request_id: 'ap-req' },
          },
          201,
        );
      }
      return jsonRes({ data: [], meta: { request_id: 'def' } });
    });

    const setIn = (sel: string, val: string) => {
      const el = document.body.querySelector<HTMLInputElement | HTMLSelectElement>(sel)!;
      expect(el, `missing ${sel}`).toBeTruthy();
      el.value = val;
      el.dispatchEvent(new Event(el.tagName === 'SELECT' ? 'change' : 'input'));
    };
    const setChk = (sel: string, checked: boolean) => {
      const el = document.body.querySelector<HTMLInputElement>(sel)!;
      expect(el, `missing ${sel}`).toBeTruthy();
      el.checked = checked;
      el.dispatchEvent(new Event('change'));
    };

    const createModal = mount(DeployAppModal, {
      props: { open: true, app: null, hosts: [makeHost()], clusters: [] },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    setIn('[data-testid="deploy-app-name-input"]', 'Payments API');
    setIn('[data-testid="deploy-app-repo-input"]', 'https://example.com/org/payments.git');
    setIn('[data-testid="deploy-app-target-port-input"]', '8080');
    setIn('[data-testid="deploy-app-domain-input"]', 'Pay.Example.COM');
    setChk('[data-testid="deploy-nginx-auto-proxy-toggle"]', true);
    setIn('[data-testid="deploy-hc-kind-select"]', DEPLOY_HEALTHCHECK_KIND.HTTP);
    setIn('[data-testid="deploy-hc-path-input"]', '/readyz');
    setIn('[data-testid="deploy-hc-timeout-input"]', '25');
    setIn('[data-testid="deploy-memory-mb-input"]', '512');
    setIn('[data-testid="deploy-cpu-mcores-input"]', '1000');
    setIn('[data-testid="deploy-docker-network-input"]', 'App-Net');
    document.body.querySelector<HTMLButtonElement>('[data-testid="deploy-add-volume-btn"]')!.click();
    await nextTick();
    setIn('[data-testid="deploy-vol-source-0"]', 'payments-data');
    setIn('[data-testid="deploy-vol-target-0"]', '/data');
    setChk('[data-testid="deploy-allow-existing-volumes-checkbox"]', true);
    await flushPromises();

    document.body.querySelector<HTMLButtonElement>('[data-testid="four-eyes-request-btn"]')!.click();
    await flushPromises();
    expect(capturedApprovals[0]).toEqual({
      slug: 'payments-api',
      build_kind: 'dockerfile',
      node_id: NODE_ID,
      cluster_id: null,
      k8s_namespace: null,
      repo_url: 'https://example.com/org/payments.git',
      branch: 'main',
      dockerfile_path: 'Dockerfile',
      compose_path: null,
      manifest_path: null,
      build_context_dir: '.',
      allow_bind_mounts: false,
      auto_deploy: false,
      require_approval: false,
      target_port: 8080,
      host_port: null,
      allow_existing_volumes: true,
      nginx_auto_proxy: true,
      public_domain: 'pay.example.com',
      volume_bindings: [{ source: 'payments-data', target: '/data', read_only: false }],
      docker_network: 'App-Net',
      memory_mb: 512,
      cpu_millicores: 1000,
      healthcheck_kind: 'http',
      healthcheck_path: '/readyz',
      healthcheck_timeout_secs: 25,
    });
    createModal.unmount();

    const editModal = mount(DeployAppModal, {
      props: {
        open: true,
        app: makeApp({
          healthcheck_kind: DEPLOY_HEALTHCHECK_KIND.HTTP,
          healthcheck_path: '/readyz',
          healthcheck_timeout_secs: 25,
          memory_mb: 512,
          cpu_millicores: 1000,
          docker_network: 'app-net',
        }),
        hosts: [makeHost()],
        clusters: [],
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    setIn('[data-testid="deploy-memory-mb-input"]', '');
    setIn('[data-testid="deploy-cpu-mcores-input"]', '');
    setIn('[data-testid="deploy-docker-network-input"]', '');
    await flushPromises();

    document.body.querySelector<HTMLButtonElement>('[data-testid="four-eyes-request-btn"]')!.click();
    await flushPromises();
    expect(capturedApprovals[1]).toEqual({
      app_id: APP_ID,
      slug: 'payments-api',
      build_kind: 'dockerfile',
      node_id: NODE_ID,
      cluster_id: null,
      k8s_namespace: null,
      repo_url: 'https://example.com/org/payments.git',
      branch: 'main',
      dockerfile_path: 'Dockerfile',
      compose_path: null,
      manifest_path: null,
      build_context_dir: '.',
      allow_bind_mounts: false,
      auto_deploy: true,
      require_approval: false,
      target_port: 8080,
      host_port: null,
      allow_existing_volumes: true,
      nginx_auto_proxy: true,
      public_domain: 'pay.example.com',
      volume_bindings: [{ source: 'payments-data', target: '/data', read_only: false }],
      healthcheck_kind: 'http',
      healthcheck_path: '/readyz',
      healthcheck_timeout_secs: 25,
      clear_memory_mb: true,
      clear_cpu_millicores: true,
      clear_docker_network: true,
    });
    expect('memory_mb' in (capturedApprovals[1] ?? {})).toBe(false);
    expect('cpu_millicores' in (capturedApprovals[1] ?? {})).toBe(false);
    expect('docker_network' in (capturedApprovals[1] ?? {})).toBe(false);
    editModal.unmount();
  });
});
