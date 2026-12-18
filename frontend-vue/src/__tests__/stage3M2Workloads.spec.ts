import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { nextTick } from 'vue';
import ui from '@nuxt/ui/vue-plugin';
import { CANONICAL_ROUTES, createAppRouter } from '@/router';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import AppShell from '@/components/layout/AppShell.vue';
import WorkloadsView from '@/views/WorkloadsView.vue';
import StackDeployModal from '@/components/workloads/StackDeployModal.vue';
import StackInspectDrawer from '@/components/workloads/StackInspectDrawer.vue';
import VolumesNetworksTab from '@/components/workloads/VolumesNetworksTab.vue';
import ImagesRegistriesTab from '@/components/workloads/ImagesRegistriesTab.vue';
import {
  buildApprovalHelper,
  canonicalJsonStringify,
  isReservedNetworkName,
  validateDockerResourceName,
  type DockerStackDto,
} from '@/api/workloads';
import {
  validateRegistryServerAddress,
  type ContainerRegistryDto,
} from '@/api/registries';

const WS_A = '11111111-2222-4333-8444-555555555555';
const WS_B = '99999999-8888-4777-8666-555555555555';
const NODE_1 = 'aaaa1111-2222-4333-8444-555555555555';
const NODE_2 = 'bbbb1111-2222-4333-8444-555555555555';
const STACK_1 = 'cccc1111-2222-4333-8444-555555555555';
const REG_1 = 'dddd1111-2222-4333-8444-555555555555';
const APPROVAL_UUID = '01935a7b-4f10-7000-8000-000000000077';

const jsonRes = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

const makeUser = (role: 'admin' | 'operator' | 'viewer' = 'admin') => ({
  id: `u-${role}`,
  email: `${role}@local`,
  display_name: role,
  role,
  workspace_id: WS_A,
  totp_enabled: true,
  workspaces: [
    { id: WS_A, name: 'Workspace Alpha', role },
    { id: WS_B, name: 'Workspace Beta', role },
  ],
});

const makeHost = (
  id: string,
  hostname: string,
  runtime_kind: 'docker' | 'docker_swarm' | 'kubernetes' | 'bare_metal' = 'docker',
  status: 'online' | 'degraded' | 'offline' = 'online',
) => ({
  id,
  workspace_id: WS_A,
  cluster_id: null,
  hostname,
  runtime_kind,
  status,
  agent_version: '0.2.0',
  os_arch: 'linux/amd64',
  host_shell_enabled: false,
  last_heartbeat_at: status === 'online' ? '2026-12-01T12:00:00Z' : null,
  checked_at: status === 'online' ? '2026-12-01T12:00:00Z' : null,
  metadata: {},
  tunnel_connected: status === 'online',
  tunnel_rtt_ms: status === 'online' ? 3 : null,
  dropped_logs_total: 0,
  created_at: '2026-12-01T00:00:00Z',
  updated_at: '2026-12-01T12:00:00Z',
});

const makeStack = (overrides: Partial<DockerStackDto> = {}): DockerStackDto => ({
  id: STACK_1,
  workspace_id: WS_A,
  node_id: NODE_1,
  name: 'edge-proxy',
  compose_yaml: 'services:\n  web:\n    image: nginx:1.27-alpine\n    ports:\n      - "8080:80"\n',
  normalized_spec: {
    services: {
      web: {
        image: 'nginx:1.27-alpine',
        command: [],
        environment: {},
        ports: [{ host_ip: null, host_port: 8080, container_port: 80, protocol: 'tcp' }],
        volumes: [],
        networks: [],
        restart_policy: null,
        replicas: 1,
        labels: {},
        memory_limit_bytes: null,
        nano_cpus: null,
      },
    },
    volumes: {},
    networks: {},
  },
  spec_sha256: 'ab'.repeat(32),
  status: 'running',
  services_count: 1,
  last_error: null,
  last_reconciled_at: '2026-12-01T12:05:00Z',
  locked_until: null,
  created_at: '2026-12-01T12:00:00Z',
  updated_at: '2026-12-01T12:05:00Z',
  ...overrides,
});

const makeRegistry = (overrides: Partial<ContainerRegistryDto> = {}): ContainerRegistryDto => ({
  id: REG_1,
  workspace_id: WS_A,
  name: 'ghcr-prod',
  server_address: 'ghcr.io',
  username: 'ci-robot',
  has_credentials: true,
  credentials_key_version: 1,
  tls_verify: true,
  created_at: '2026-12-01T10:00:00Z',
  updated_at: '2026-12-01T10:00:00Z',
  ...overrides,
});

async function submitStepUpOtp(code: string): Promise<void> {
  await nextTick();
  const input = document.body.querySelector<HTMLInputElement>('#step-up-totp-code');
  expect(input).not.toBeNull();
  if (input) {
    input.value = code;
    input.dispatchEvent(new Event('input'));
  }
  await nextTick();
  input?.closest('form')?.dispatchEvent(new Event('submit', { cancelable: true }));
  await flushPromises();
}

function setField(selector: string, value: string): void {
  const el = document.body.querySelector<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>(selector);
  expect(el).not.toBeNull();
  if (el) {
    el.value = value;
    el.dispatchEvent(new Event(el.tagName === 'SELECT' ? 'change' : 'input'));
  }
}

function setCheck(selector: string, checked: boolean): void {
  const el = document.body.querySelector<HTMLInputElement>(selector);
  expect(el).not.toBeNull();
  if (el) {
    el.checked = checked;
    el.dispatchEvent(new Event('change'));
  }
}

describe('Stage 3 M2-C Docker Stacks, Volumes, Networks, Images & Registries UI', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    localStorage.clear();
    sessionStorage.clear();
    document.body.innerHTML = '';
  });

  afterEach(() => {
    vi.restoreAllMocks();
    document.body.innerHTML = '';
  });

  it('Class 1: preserves exact 14 canonical routes and validates M2 contracts & canonical 4-Eyes JSON ordering', () => {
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

    expect(validateDockerResourceName('edge-proxy_1.0')).toBeNull();
    expect(validateDockerResourceName('-bad-start')).not.toBeNull();
    expect(validateDockerResourceName('bad/name')).not.toBeNull();
    expect(isReservedNetworkName('bridge')).toBe(true);
    expect(isReservedNetworkName('Host')).toBe(true);
    expect(isReservedNetworkName('none')).toBe(true);
    expect(isReservedNetworkName('app-net')).toBe(false);

    expect(validateRegistryServerAddress('ghcr.io', true)).toBeNull();
    expect(validateRegistryServerAddress('https://quay.io:8443', true)).toBeNull();
    expect(validateRegistryServerAddress('http://registry.internal:5000', true)).not.toBeNull();
    expect(validateRegistryServerAddress('http://registry.internal:5000', false)).toBeNull();
    expect(validateRegistryServerAddress('ghcr.io/org/repo', true)).not.toBeNull();
    expect(validateRegistryServerAddress('user:pass@ghcr.io', true)).not.toBeNull();

    const canonical = canonicalJsonStringify({
      spec_sha256: 'ab'.repeat(32),
      node_id: NODE_1,
      registry_ids: [REG_1],
      name: 'edge-proxy',
    });
    expect(canonical).toBe(
      `{"name":"edge-proxy","node_id":"${NODE_1}","registry_ids":["${REG_1}"],"spec_sha256":"${'ab'.repeat(32)}"}`,
    );

    const helper = buildApprovalHelper('docker.stack.bind_mount', `${NODE_1}:edge-proxy`, {
      node_id: NODE_1,
      name: 'edge-proxy',
      spec_sha256: 'ab'.repeat(32),
      registry_ids: [REG_1],
    });
    expect(helper.action_kind).toBe('docker.stack.bind_mount');
    expect(helper.target_id).toBe(`${NODE_1}:edge-proxy`);
    expect(helper.canonical_json).toBe(canonical);
  });

  it('Class 2: WorkloadsView switches 4 workbench sections, preserves 3 Workloads sub-tabs, enforces <=1 primary CTA, and resets state on workspace switch', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-adm', makeUser('admin'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/workloads?tab=deployments');
    await router.isReady();

    let stacksCalls = 0;
    let registriesCalls = 0;
    let holdWsBStacks = false;
    const wsBGate: { resolve: ((r: Response) => void) | null } = { resolve: null };

    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = String(input);
      const ws = new Headers(init?.headers).get('X-Workspace-Id');
      if (url.includes('/api/v1/workloads/docker/stacks')) {
        stacksCalls += 1;
        if (ws === WS_B && holdWsBStacks) {
          holdWsBStacks = false;
          return new Promise<Response>((resolve) => {
            wsBGate.resolve = resolve;
          });
        }
        const items = ws === WS_B
          ? [makeStack({ id: 'stk-b', workspace_id: WS_B, name: 'beta-stack' })]
          : [makeStack({ id: STACK_1, workspace_id: WS_A, name: 'alpha-stack' })];
        return Promise.resolve(jsonRes({ data: items, meta: { request_id: 'r-stk', has_more: false } }));
      }
      if (url.includes('/api/v1/workloads/registries')) {
        registriesCalls += 1;
        const regs = ws === WS_B
          ? [makeRegistry({ id: 'reg-b', workspace_id: WS_B, name: 'beta-reg' })]
          : [makeRegistry({ id: REG_1, workspace_id: WS_A, name: 'alpha-reg' })];
        return Promise.resolve(jsonRes({ data: regs, meta: { request_id: 'r-reg', has_more: false } }));
      }
      if (url.includes('/api/v1/workloads/docker/volumes')) {
        return Promise.resolve(jsonRes({ data: { node_id: NODE_1, items: [] }, meta: { request_id: 'r-v' } }));
      }
      if (url.includes('/api/v1/workloads/docker/images')) {
        return Promise.resolve(jsonRes({ data: { node_id: NODE_1, items: [] }, meta: { request_id: 'r-i' } }));
      }
      if (url.includes('/api/v1/workloads')) {
        return Promise.resolve(jsonRes({ data: { k8s_configured: true, items: [] }, meta: { request_id: 'r-w' } }));
      }
      if (url.includes('/api/v1/hosts')) {
        return Promise.resolve(jsonRes({ data: [makeHost(NODE_1, 'docker-01', 'docker', 'online')], meta: { request_id: 'r-h' } }));
      }
      if (url.includes('/api/v1/agents')) {
        return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-ag' } }));
      }
      if (url.includes('/api/v1/settings')) {
        return Promise.resolve(jsonRes({ data: { workspace_id: ws, name: 'Ops', require_four_eyes: false, retention: { raw_metrics_days: 7, metrics_1m_days: 90, audit_events_days: 365 } }, meta: { request_id: 'r-s' } }));
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-x' } }));
    });

    const wrapper = mount(WorkloadsView, { global: { plugins: [router] }, attachTo: document.body });
    await flushPromises();

    // UI v6 flattened 1-bar runtime switcher (4 runtime tabs) & <=1 primary CTA
    expect(wrapper.findAll('[role="tab"]')).toHaveLength(4);
    expect(wrapper.findAll('.btn-primary').length).toBeLessThanOrEqual(1);

    const runtimeBtns = wrapper.findAll('[data-testid^="wl-runtime-"]');
    expect(runtimeBtns.map((b) => b.text().replace(/\d+$/, '').trim())).toEqual([
      'Kubernetes',
      'Docker & Compose',
      'Swarm',
      'Registries & Helm',
    ]);

    // Switch to Docker & Compose -> Compose Stacks
    await wrapper.find('[data-testid="wl-runtime-docker"]').trigger('click');
    await flushPromises();
    await wrapper.find('[data-testid="wl-section-stacks"]').trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('alpha-stack');
    expect(wrapper.findAll('.btn-primary').length).toBeLessThanOrEqual(1);

    // Switch to Volumes & Networks
    await wrapper.find('[data-testid="wl-section-resources"]').trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('Volumes');
    expect(wrapper.text()).toContain('Networks');
    expect(wrapper.findAll('.btn-primary').length).toBeLessThanOrEqual(1);

    // Switch to Registries & Helm -> Images & Registries
    await wrapper.find('[data-testid="wl-runtime-registries"]').trigger('click');
    await flushPromises();
    await wrapper.find('[data-testid="wl-section-images"]').trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('alpha-reg');
    expect(wrapper.findAll('.btn-primary').length).toBeLessThanOrEqual(1);

    // Workspace switch while Compose Stacks fetch is pending clears WS_A data immediately
    await wrapper.find('[data-testid="wl-runtime-docker"]').trigger('click');
    await flushPromises();
    await wrapper.find('[data-testid="wl-section-stacks"]').trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('alpha-stack');

    holdWsBStacks = true;
    auth.setWorkspaceId(WS_B);
    await nextTick();
    expect(wrapper.text()).not.toContain('alpha-stack');

    wsBGate.resolve?.(jsonRes({ data: [makeStack({ id: 'stk-b', workspace_id: WS_B, name: 'beta-stack' })], meta: { request_id: 'r-b' } }));
    await flushPromises();
    expect(wrapper.text()).toContain('beta-stack');
    expect(stacksCalls).toBeGreaterThanOrEqual(2);
    expect(registriesCalls).toBeGreaterThanOrEqual(2);

    wrapper.unmount();
  });

  it('Class 2 & 3: StackDeployModal previews diff, gates bind mounts with Admin Step-Up + 4-Eyes + preserves input on error, and guards double-submit', async () => {
    useAuthStore().setSession('jwt-adm', makeUser('admin'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/workloads?section=stacks');
    await router.isReady();

    const stepUpPayloads: Record<string, unknown>[] = [];
    const deployCalls: { headers: Headers; body: Record<string, unknown> }[] = [];
    let failDeploy = false;
    const deployDeferred: { resolve: ((r: Response) => void) | null } = { resolve: null };
    let holdDeploy = false;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);
      if (url.includes('/api/v1/auth/step-up') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        stepUpPayloads.push(body);
        return jsonRes({ data: { step_up_token: `sup-${body.action}` }, meta: { request_id: 'r-su' } });
      }
      if (url.includes('/api/v1/workloads/docker/stacks/preview') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}')) as { compose_yaml: string; node_id: string; name: string };
        const hasBind = body.compose_yaml.includes('/opt/data:/data');
        return jsonRes({
          data: {
            node_id: body.node_id,
            name: body.name,
            spec: {
              services: {
                web: {
                  image: 'nginx:1.27-alpine',
                  command: [],
                  environment: {},
                  ports: [{ host_ip: null, host_port: 8080, container_port: 80, protocol: 'tcp' }],
                  volumes: hasBind
                    ? [{ kind: 'bind', source: '/opt/data', target: '/data', read_only: true }]
                    : [],
                  networks: [],
                  restart_policy: null,
                  replicas: 1,
                  labels: {},
                  memory_limit_bytes: null,
                  nano_cpus: null,
                },
              },
              volumes: {},
              networks: {},
            },
            spec_sha256: hasBind ? 'cd'.repeat(32) : 'ab'.repeat(32),
            has_bind_mounts: hasBind,
            services_count: 1,
            existing_stack_id: null,
            existing_spec_sha256: null,
            diff: { added: ['web'], removed: [], changed: [], unchanged: [] },
          },
          meta: { request_id: 'r-prev' },
        });
      }
      if (url.includes('/api/v1/workloads/docker/stacks') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        deployCalls.push({ headers, body });
        if (failDeploy) {
          return jsonRes({ error: { code: 'CONFLICT', message: 'stack already reconciling', request_id: 'r-409' } }, 409);
        }
        if (holdDeploy) {
          holdDeploy = false;
          return new Promise<Response>((resolve) => {
            deployDeferred.resolve = resolve;
          });
        }
        return jsonRes({
          data: {
            stack: makeStack({ name: body.name }),
            report: { stack_name: body.name, spec_sha256: 'ab'.repeat(32), services: [], status: 'running' },
          },
          meta: { request_id: 'r-dep' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    // Mount AppShell so global StepUpTotpModal is mounted
    const shell = mount(AppShell, { global: { plugins: [router] }, attachTo: document.body });
    await flushPromises();

    // 1. Safe Compose YAML (has_bind_mounts: false) deploys without Step-Up
    const modalWrap = mount(StackDeployModal, {
      props: {
        open: true,
        dockerNodes: [makeHost(NODE_1, 'docker-01', 'docker', 'online')],
        registries: [makeRegistry()],
        requireFourEyes: true,
      },
      attachTo: document.body,
    });
    await nextTick();

    setField('[data-testid="stack-name-input"]', 'web-safe');
    setField('[data-testid="stack-yaml-input"]', 'services:\n  web:\n    image: nginx:1.27-alpine\n    ports:\n      - "8080:80"\n');
    setCheck(`[data-testid="stack-registry-${REG_1}"]`, true);
    await nextTick();

    document.body.querySelector<HTMLButtonElement>('[data-testid="stack-preview-btn"]')?.click();
    await flushPromises();

    expect(document.body.textContent).toContain('Added');
    expect(document.body.querySelector('[data-testid="stack-bind-mount-warning"]')).toBeNull();

    // Double-submit guard while deploy is in flight
    holdDeploy = true;
    document.body.querySelector<HTMLFormElement>('[data-testid="stack-deploy-form"]')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await nextTick();
    document.body.querySelector<HTMLFormElement>('[data-testid="stack-deploy-form"]')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    expect(deployCalls).toHaveLength(1);
    expect(deployCalls[0].body.registry_ids).toEqual([REG_1]);
    expect(deployCalls[0].headers.get('X-Step-Up-Token')).toBeNull();

    deployDeferred.resolve?.(jsonRes({
      data: {
        stack: makeStack({ name: 'web-safe' }),
        report: { stack_name: 'web-safe', spec_sha256: 'ab'.repeat(32), services: [], status: 'running' },
      },
      meta: { request_id: 'r-ok' },
    }));
    await flushPromises();
    modalWrap.unmount();

    // 2. Bind-mount Compose YAML (has_bind_mounts: true) prompts Step-Up + 4-Eyes and preserves dirty input on 409
    const bindWrap = mount(StackDeployModal, {
      props: {
        open: true,
        dockerNodes: [makeHost(NODE_1, 'docker-01', 'docker', 'online')],
        registries: [makeRegistry()],
        requireFourEyes: true,
      },
      attachTo: document.body,
    });
    await nextTick();

    setField('[data-testid="stack-name-input"]', 'web-bind');
    setField('[data-testid="stack-yaml-input"]', 'services:\n  web:\n    image: nginx:1.27-alpine\n    volumes:\n      - "/opt/data:/data:ro"\n');
    await nextTick();

    document.body.querySelector<HTMLButtonElement>('[data-testid="stack-preview-btn"]')?.click();
    await flushPromises();

    expect(document.body.querySelector('[data-testid="stack-bind-mount-warning"]')).not.toBeNull();
    expect(document.body.textContent).toContain('docker.stack.bind_mount');
    setField('[data-testid="stack-approval-id-input"]', APPROVAL_UUID);
    await nextTick();

    failDeploy = true;
    document.body.querySelector<HTMLFormElement>('[data-testid="stack-deploy-form"]')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    await submitStepUpOtp('123456');

    expect(stepUpPayloads[0]).toEqual({
      totp_code: '123456',
      action: 'stack.deploy_bind_mounts',
      target_id: `${NODE_1}:web-bind`,
    });
    expect(deployCalls[1].headers.get('X-Step-Up-Token')).toBe('sup-stack.deploy_bind_mounts');
    expect(deployCalls[1].headers.get('X-Approval-Request-Id')).toBe(APPROVAL_UUID);
    expect(document.body.querySelector('[role="alert"]')?.textContent).toContain('already reconciling');
    expect(document.body.querySelector<HTMLInputElement>('[data-testid="stack-name-input"]')?.value).toBe('web-bind');

    // Closing modal while Step-Up prompt is active cancels orphaned Step-Up state
    const appStore = useAppStore();
    document.body.querySelector<HTMLFormElement>('[data-testid="stack-deploy-form"]')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await nextTick();
    expect(appStore.stepUpPrompt).not.toBeNull();
    await bindWrap.setProps({ open: false });
    await flushPromises();
    expect(appStore.stepUpPrompt).toBeNull();

    bindWrap.unmount();
    shell.unmount();
  });

  it('Class 2: StacksTab & StackInspectDrawer inspect ?live=true, reconcile, and delete stack with remove_volumes Step-Up', async () => {
    useAuthStore().setSession('jwt-adm', makeUser('admin'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/workloads?section=stacks');
    await router.isReady();

    let liveInspectCalled = false;
    let reconcileCalled = false;
    let deleteStepUpHeader: string | null = null;
    let deleteUrl = '';
    const stackWithError = makeStack({
      status: 'failed',
      last_error: 'pull access denied for private/img:latest; secret=[REDACTED]',
    });

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);
      if (url.includes('/api/v1/auth/step-up') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        return jsonRes({ data: { step_up_token: `sup-${body.action}` }, meta: { request_id: 'r-su' } });
      }
      if (url.includes(`/api/v1/workloads/docker/stacks/${STACK_1}/reconcile`) && method === 'POST') {
        reconcileCalled = true;
        return jsonRes({
          data: {
            stack: makeStack({ status: 'running', last_error: null }),
            report: { stack_name: 'edge-proxy', spec_sha256: 'ab'.repeat(32), services: [], status: 'running' },
          },
          meta: { request_id: 'r-rec' },
        });
      }
      if (url.includes(`/api/v1/workloads/docker/stacks/${STACK_1}?live=true`) && method === 'GET') {
        liveInspectCalled = true;
        return jsonRes({
          data: {
            ...stackWithError,
            live: {
              stack_name: 'edge-proxy',
              spec_sha256: 'ab'.repeat(32),
              status: 'running',
              services: [
                {
                  name: 'web',
                  image: 'nginx:1.27-alpine',
                  desired_replicas: 1,
                  running_replicas: 1,
                  status: 'running',
                  container_ids: ['ctr-1234567890ab'],
                },
              ],
            },
          },
          meta: { request_id: 'r-live' },
        });
      }
      if (url.includes(`/api/v1/workloads/docker/stacks/${STACK_1}`) && method === 'DELETE') {
        deleteUrl = url;
        deleteStepUpHeader = headers.get('X-Step-Up-Token');
        return jsonRes({
          data: { stack_name: 'edge-proxy', removed_containers: 1, removed_networks: 1, removed_volumes: 1 },
          meta: { request_id: 'r-del' },
        });
      }
      if (url.includes('/api/v1/workloads/docker/stacks')) {
        return jsonRes({ data: [stackWithError], meta: { request_id: 'r-stk', has_more: false } });
      }
      if (url.includes('/api/v1/hosts')) {
        return jsonRes({ data: [makeHost(NODE_1, 'docker-01', 'docker', 'online')], meta: { request_id: 'r-h' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrapper = mount(AppShell, { global: { plugins: [router] }, attachTo: document.body });
    await flushPromises();

    expect(wrapper.text()).toContain('edge-proxy');
    expect(wrapper.text()).toContain('abababababab...');

    // Expand error detail
    await wrapper.find('[data-testid="stack-error-toggle"]').trigger('click');
    await nextTick();
    expect(wrapper.text()).toContain('pull access denied');

    // Inspect drawer + ?live=true refresh
    await wrapper.find('[data-testid="stack-inspect-btn"]').trigger('click');
    await flushPromises();
    expect(document.body.querySelector('.drawer-panel')?.textContent).toContain('edge-proxy');
    document.body.querySelector<HTMLButtonElement>('[data-testid="stack-live-refresh-btn"]')?.click();
    await flushPromises();
    expect(liveInspectCalled).toBe(true);
    const drawerText = document.body.querySelector('.drawer-panel')?.textContent ?? '';
    expect(drawerText).toContain('Running (1/1)');
    expect(drawerText).toContain('ctr-12345678');
    document.body.querySelector<HTMLButtonElement>('[aria-label="Close drawer"]')?.click();
    await nextTick();

    // Reconcile
    await wrapper.find('[data-testid="stack-reconcile-btn"]').trigger('click');
    await flushPromises();
    expect(reconcileCalled).toBe(true);

    // Delete with remove_volumes checked -> Step-Up required
    await wrapper.find('[data-testid="stack-delete-btn"]').trigger('click');
    await nextTick();
    setCheck('[data-testid="stack-delete-volumes-checkbox"]', true);
    await nextTick();
    document.body.querySelector<HTMLFormElement>('[data-testid="stack-delete-form"]')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    await submitStepUpOtp('222333');

    expect(deleteUrl).toContain('remove_volumes=true');
    expect(deleteStepUpHeader).toBe('sup-stack.remove_volumes');

    wrapper.unmount();
  });

  it('Class 2: VolumesNetworksTab protects built-in bridge/host/none networks and enforces Step-Up on volume delete & prune', async () => {
    useAuthStore().setSession('jwt-adm', makeUser('admin'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/workloads?section=resources');
    await router.isReady();

    // Empty Docker nodes renders honest empty state
    const emptyWrap = mount(VolumesNetworksTab, {
      props: {
        dockerNodes: [],
        isAdmin: true,
        isOperatorOrHigher: true,
        workspaceId: WS_A,
      },
      global: { plugins: [router] },
    });
    expect(emptyWrap.text()).toContain('No Docker or Swarm Nodes Enrolled');
    emptyWrap.unmount();

    const emptyImgWrap = mount(ImagesRegistriesTab, {
      props: {
        dockerNodes: [],
        registries: [makeRegistry()],
        registriesLoading: false,
        registriesError: null,
        isAdmin: true,
        isOperatorOrHigher: true,
        workspaceId: WS_A,
      },
      global: { plugins: [router] },
    });
    expect(emptyImgWrap.text()).toContain('ghcr-prod');
    await emptyImgWrap.find('[data-testid="img-toggle-images"]').trigger('click');
    await nextTick();
    expect(emptyImgWrap.text()).toContain('No Docker or Swarm Nodes Enrolled');
    emptyImgWrap.unmount();

    const stepUpPayloads: Record<string, unknown>[] = [];
    let volDeleteHeaders: Headers | null = null;
    let volPruneHeaders: Headers | null = null;
    let netDeleteCalled = false;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);
      if (url.includes('/api/v1/auth/step-up') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        stepUpPayloads.push(body);
        return jsonRes({ data: { step_up_token: `sup-${body.action}` }, meta: { request_id: 'r-su' } });
      }
      if (url.includes('/api/v1/workloads/docker/volumes/prune') && method === 'POST') {
        volPruneHeaders = headers;
        return jsonRes({ data: { removed_count: 1, reclaimed_bytes: 1024, removed_ids: ['old-vol'] }, meta: { request_id: 'r-vp' } });
      }
      if (url.includes('/api/v1/workloads/docker/volumes/app_data') && method === 'DELETE') {
        volDeleteHeaders = headers;
        return jsonRes({ data: { removed: true, name: 'app_data' }, meta: { request_id: 'r-vd' } });
      }
      if (url.includes('/api/v1/workloads/docker/volumes') && method === 'GET') {
        return jsonRes({
          data: {
            node_id: NODE_1,
            items: [
              { name: 'app_data', driver: 'local', mountpoint: '/var/lib/docker/volumes/app_data/_data', created_at: '2026-12-01T10:00:00Z', labels: {}, scope: 'local' },
            ],
          },
          meta: { request_id: 'r-vl' },
        });
      }
      if (url.includes('/api/v1/workloads/docker/networks/app-net') && method === 'DELETE') {
        netDeleteCalled = true;
        return jsonRes({ data: { removed: true, id_or_name: 'app-net' }, meta: { request_id: 'r-nd' } });
      }
      if (url.includes('/api/v1/workloads/docker/networks') && method === 'GET') {
        return jsonRes({
          data: {
            node_id: NODE_1,
            items: [
              { id: 'net-bridge', name: 'bridge', driver: 'bridge', scope: 'local', internal: false, attachable: false, containers_count: 2, labels: {} },
              { id: 'net-host', name: 'host', driver: 'host', scope: 'local', internal: false, attachable: false, containers_count: 0, labels: {} },
              { id: 'net-none', name: 'none', driver: 'null', scope: 'local', internal: false, attachable: false, containers_count: 0, labels: {} },
              { id: 'net-custom', name: 'app-net', driver: 'bridge', scope: 'local', internal: true, attachable: true, containers_count: 0, labels: {} },
            ],
          },
          meta: { request_id: 'r-nl' },
        });
      }
      if (url.includes('/api/v1/hosts')) {
        return jsonRes({
          data: [
            makeHost(NODE_2, 'docker-off', 'docker', 'offline'),
            makeHost(NODE_1, 'docker-on', 'docker', 'online'),
          ],
          meta: { request_id: 'r-h' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const shell = mount(AppShell, { global: { plugins: [router, ui] }, attachTo: document.body });
    await flushPromises();

    // Auto-selects online node NODE_1
    const nodeSelect = shell.find('[data-testid="docker-node-select"]');
    expect(nodeSelect.text()).toContain('docker-on');
    expect(shell.text()).toContain('app_data');

    // Delete volume -> Step-Up volume.remove
    await shell.find('[data-testid="volume-delete-app_data"]').trigger('click');
    await nextTick();
    setField('[data-testid="resource-approval-id-input"]', APPROVAL_UUID);
    await nextTick();
    document.body.querySelector<HTMLFormElement>('[data-testid="resource-confirm-form"]')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    await submitStepUpOtp('444555');

    expect(stepUpPayloads[0]).toEqual({ totp_code: '444555', action: 'volume.remove', target_id: `${NODE_1}:app_data` });
    expect((volDeleteHeaders as Headers | null)?.get('X-Step-Up-Token')).toBe('sup-volume.remove');
    expect((volDeleteHeaders as Headers | null)?.get('X-Approval-Request-Id')).toBe(APPROVAL_UUID);

    // Prune volumes -> Step-Up volume.prune
    await shell.find('[data-testid="volumes-prune-btn"]').trigger('click');
    await nextTick();
    document.body.querySelector<HTMLFormElement>('[data-testid="resource-confirm-form"]')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    await submitStepUpOtp('555666');
    expect(stepUpPayloads[1]).toEqual({ totp_code: '555666', action: 'volume.prune', target_id: NODE_1 });
    expect((volPruneHeaders as Headers | null)?.get('X-Step-Up-Token')).toBe('sup-volume.prune');

    // Switch to Networks -> bridge/host/none disabled, custom app-net enabled & deletable
    await shell.find('[data-testid="res-toggle-networks"]').trigger('click');
    await flushPromises();

    for (const builtin of ['bridge', 'host', 'none']) {
      const btn = shell.find<HTMLButtonElement>(`[data-testid="network-delete-${builtin}"]`);
      expect(btn.element.disabled).toBe(true);
    }
    const customBtn = shell.find<HTMLButtonElement>('[data-testid="network-delete-app-net"]');
    expect(customBtn.element.disabled).toBe(false);
    await customBtn.trigger('click');
    await nextTick();
    document.body.querySelector<HTMLFormElement>('[data-testid="resource-confirm-form"]')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    expect(netDeleteCalled).toBe(true);

    shell.unmount();
  });

  it('Class 2: ImagesRegistriesTab creates registry, shows has_credentials, enforces Step-Up on secret rotation & delete, and resets on workspace switch', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-adm', makeUser('admin'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/workloads?section=images');
    await router.isReady();

    let registries: ContainerRegistryDto[] = [makeRegistry()];
    const createdBodies: Record<string, unknown>[] = [];
    const updatedCalls: { headers: Headers; body: Record<string, unknown> }[] = [];
    let deleteRegHeaders: Headers | null = null;
    const stepUpPayloads: Record<string, unknown>[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);
      const ws = headers.get('X-Workspace-Id');

      if (url.includes('/api/v1/auth/step-up') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        stepUpPayloads.push(body);
        return jsonRes({ data: { step_up_token: `sup-${body.action}` }, meta: { request_id: 'r-su' } });
      }
      if (url.includes(`/api/v1/workloads/registries/${REG_1}`) && method === 'PUT') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        updatedCalls.push({ headers, body });
        return jsonRes({ data: makeRegistry({ tls_verify: body.tls_verify ?? true }), meta: { request_id: 'r-upd' } });
      }
      if (url.includes(`/api/v1/workloads/registries/${REG_1}`) && method === 'DELETE') {
        deleteRegHeaders = headers;
        registries = [];
        return jsonRes({ data: { deleted: true, id: REG_1 }, meta: { request_id: 'r-del' } });
      }
      if (url.includes('/api/v1/workloads/registries') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        createdBodies.push(body);
        const created = makeRegistry({
          id: 'reg-new',
          name: body.name,
          server_address: body.server_address,
          username: body.username ?? null,
          has_credentials: Boolean(body.secret),
          tls_verify: Boolean(body.tls_verify),
        });
        registries = [created, ...registries];
        return jsonRes({ data: created, meta: { request_id: 'r-cr' } }, 201);
      }
      if (url.includes('/api/v1/workloads/registries') && method === 'GET') {
        return jsonRes({
          data: ws === WS_B ? [] : registries,
          meta: { request_id: 'r-gl', has_more: false },
        });
      }
      if (url.includes('/api/v1/workloads/docker/images') && method === 'GET') {
        return jsonRes({
          data: {
            node_id: NODE_1,
            items: [
              { id: 'sha256:abcdef1234567890', repo_tags: ['nginx:1.27-alpine'], size_bytes: 42 * 1024 * 1024, created_at: 1733054400 },
              { id: 'sha256:0000111122223333', repo_tags: [], size_bytes: 1024, created_at: 1733054400 },
            ],
          },
          meta: { request_id: 'r-img' },
        });
      }
      if (url.includes('/api/v1/hosts')) {
        return jsonRes({ data: ws === WS_B ? [] : [makeHost(NODE_1, 'docker-01', 'docker', 'online')], meta: { request_id: 'r-h' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const shell = mount(AppShell, { global: { plugins: [router] }, attachTo: document.body });
    await flushPromises();

    // Renders Configured badge and never renders plaintext secrets
    expect(shell.text()).toContain('ghcr-prod');
    expect(shell.text()).toContain('Configured');

    // Create a public/anonymous HTTPS registry (no Step-Up needed)
    await shell.find('[data-testid="add-registry-btn"]').trigger('click');
    await nextTick();
    setField('[data-testid="registry-name-input"]', 'dockerhub-anon');
    setField('[data-testid="registry-address-input"]', 'registry-1.docker.io');
    await nextTick();
    document.body.querySelector<HTMLFormElement>('[data-testid="registry-form"]')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    expect(createdBodies).toHaveLength(1);
    expect(shell.text()).toContain('Anonymous');

    // Rotate credentials on REG_1 -> triggers Step-Up registry.rotate
    await shell.find(`[data-testid="registry-edit-${REG_1}"]`).trigger('click');
    await nextTick();
    setField('[data-testid="registry-secret-input"]', 'ghp_rotated_secret_value');
    await nextTick();
    setField('[data-testid="registry-approval-id-input"]', APPROVAL_UUID);
    await nextTick();
    document.body.querySelector<HTMLFormElement>('[data-testid="registry-form"]')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    await submitStepUpOtp('777888');

    expect(stepUpPayloads[0]).toEqual({ totp_code: '777888', action: 'registry.rotate', target_id: REG_1 });
    expect(updatedCalls[0].headers.get('X-Step-Up-Token')).toBe('sup-registry.rotate');
    expect(updatedCalls[0].headers.get('X-Approval-Request-Id')).toBe(APPROVAL_UUID);
    expect(updatedCalls[0].body.secret).toBe('ghp_rotated_secret_value');

    // Delete REG_1 -> triggers Step-Up registry.delete
    await shell.find(`[data-testid="registry-delete-${REG_1}"]`).trigger('click');
    await nextTick();
    document.body.querySelector<HTMLFormElement>('[data-testid="registry-delete-form"]')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    await submitStepUpOtp('888999');

    expect(stepUpPayloads[1]).toEqual({ totp_code: '888999', action: 'registry.delete', target_id: REG_1 });
    expect((deleteRegHeaders as Headers | null)?.get('X-Step-Up-Token')).toBe('sup-registry.delete');

    // Node Images tab displays image size, truncated digest, and untagged <none> cleanly
    await shell.find('[data-testid="img-toggle-images"]').trigger('click');
    await flushPromises();
    expect(shell.text()).toContain('nginx:1.27-alpine');
    expect(shell.text()).toContain('42.0 MiB');
    expect(shell.text()).toContain('<none>');
    expect(shell.text()).not.toContain('&lt;none&gt;');

    // Workspace switch clears stale images & registries
    auth.setWorkspaceId(WS_B);
    await flushPromises();
    expect(shell.text()).not.toContain('nginx:1.27-alpine');
    expect(shell.text()).not.toContain('dockerhub-anon');

    shell.unmount();
  });

  it('Class 2 & 3: StackInspectDrawer aborts ?live=true on unmount, pulls/removes/prunes images with Step-Up, creates volume/network, and enforces Viewer RBAC', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-adm', makeUser('admin'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/workloads?section=images');
    await router.isReady();

    let liveSignal: AbortSignal | undefined;
    let pullBody: Record<string, unknown> | null = null;
    let removeImgUrl = '';
    let pruneImgBody: Record<string, unknown> | null = null;
    let createVolBody: Record<string, unknown> | null = null;
    let createNetBody: Record<string, unknown> | null = null;
    const stepUpActions: string[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.includes(`/api/v1/workloads/docker/stacks/${STACK_1}?live=true`)) {
        liveSignal = init?.signal ?? undefined;
        return new Promise<Response>(() => {});
      }
      if (url.includes('/api/v1/auth/step-up') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        stepUpActions.push(body.action);
        return jsonRes({ data: { step_up_token: `sup-${body.action}` }, meta: { request_id: 'r-su' } });
      }
      if (url.includes('/api/v1/workloads/docker/images/pull') && method === 'POST') {
        pullBody = JSON.parse(String(init?.body ?? '{}'));
        return jsonRes({
          data: { id: 'sha256:9999888877776666', repo_tags: [String(pullBody?.image ?? '')], size_bytes: 12_582_912, created_at: 1733054400 },
          meta: { request_id: 'r-pull' },
        });
      }
      if (url.includes('/api/v1/workloads/docker/images/prune') && method === 'POST') {
        pruneImgBody = JSON.parse(String(init?.body ?? '{}'));
        return jsonRes({ data: { removed_count: 2, reclaimed_bytes: 4096, removed_ids: ['a', 'b'] }, meta: { request_id: 'r-ip' } });
      }
      if (url.includes('/api/v1/workloads/docker/images/') && method === 'DELETE') {
        removeImgUrl = url;
        return jsonRes({ data: { removed: true, image_id: 'sha256:abcdef1234567890' }, meta: { request_id: 'r-ir' } });
      }
      if (url.includes('/api/v1/workloads/docker/images') && method === 'GET') {
        return jsonRes({
          data: {
            node_id: NODE_1,
            items: [{ id: 'sha256:abcdef1234567890', repo_tags: ['redis:7-alpine'], size_bytes: 31_457_280, created_at: 1733054400 }],
          },
          meta: { request_id: 'r-il' },
        });
      }
      if (url.includes('/api/v1/workloads/docker/volumes') && method === 'POST') {
        createVolBody = JSON.parse(String(init?.body ?? '{}'));
        return jsonRes({ data: { name: 'pg_data', driver: 'local', mountpoint: '/var/lib/docker/volumes/pg_data/_data', created_at: '2026-12-01T10:00:00Z', labels: { tier: 'db' }, scope: 'local' }, meta: { request_id: 'r-vc' } }, 201);
      }
      if (url.includes('/api/v1/workloads/docker/networks') && method === 'POST') {
        createNetBody = JSON.parse(String(init?.body ?? '{}'));
        return jsonRes({ data: { id: 'net-2', name: 'mesh-net', driver: 'overlay', scope: 'swarm', internal: false, attachable: true, containers_count: 0, labels: {} }, meta: { request_id: 'r-nc' } }, 201);
      }
      if (url.includes('/api/v1/workloads/registries') && method === 'GET') {
        return jsonRes({ data: [makeRegistry()], meta: { request_id: 'r-reg', has_more: false } });
      }
      if (url.includes('/api/v1/hosts')) {
        return jsonRes({ data: [makeHost(NODE_1, 'docker-01', 'docker', 'online')], meta: { request_id: 'r-h' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    // 1. StackInspectDrawer aborts in-flight ?live=true fetch cleanly on unmount
    const drawerWrap = mount(StackInspectDrawer, {
      props: { open: true, stack: makeStack(), hostNames: new Map([[NODE_1, 'docker-01']]) },
      attachTo: document.body,
    });
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="stack-live-refresh-btn"]')?.click();
    await nextTick();
    expect(liveSignal?.aborted).toBe(false);
    drawerWrap.unmount();
    expect(liveSignal?.aborted).toBe(true);

    // 2. Pull, Remove & Prune Images via WorkloadsView
    const shell = mount(AppShell, { global: { plugins: [router, ui] }, attachTo: document.body });
    await flushPromises();

    await shell.find('[data-testid="img-toggle-images"]').trigger('click');
    await flushPromises();
    await shell.find('[data-testid="pull-image-btn"]').trigger('click');
    await nextTick();
    setField('[data-testid="pull-image-ref-input"]', 'ghcr.io/org/api:1.0');
    const pullRegTrigger = document.body.querySelector<HTMLElement>('[data-testid="pull-image-registry-select"]');
    expect(pullRegTrigger).not.toBeNull();
    pullRegTrigger?.click();
    await flushPromises();
    const regOption = Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]')).find(
      (o) => o.textContent?.includes('ghcr.io'),
    );
    expect(regOption).toBeDefined();
    regOption?.click();
    await flushPromises();
    document.body.querySelector<HTMLFormElement>('[data-testid="pull-image-form"]')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    expect(pullBody).toEqual({ node_id: NODE_1, image: 'ghcr.io/org/api:1.0', registry_id: REG_1 });

    await shell.find('[data-testid="image-remove-btn"]').trigger('click');
    await nextTick();
    document.body.querySelector<HTMLFormElement>('[data-testid="image-confirm-form"]')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    await submitStepUpOtp('112233');
    expect(removeImgUrl).toContain(encodeURIComponent('sha256:abcdef1234567890'));

    await shell.find('[data-testid="images-prune-btn"]').trigger('click');
    await nextTick();
    document.body.querySelector<HTMLFormElement>('[data-testid="image-confirm-form"]')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    await submitStepUpOtp('445566');
    expect(pruneImgBody).toEqual({ node_id: NODE_1, dangling_only: true });
    expect(stepUpActions).toEqual(['image.remove', 'image.prune']);

    // 3. Create Volume & Create Network via Docker & Compose -> Volumes & Networks
    await shell.find('[data-testid="wl-runtime-docker"]').trigger('click');
    await flushPromises();
    await shell.find('[data-testid="wl-section-resources"]').trigger('click');
    await flushPromises();
    await shell.find('[data-testid="open-resource-create-btn"]').trigger('click');
    await nextTick();
    setField('[data-testid="create-volume-name"]', 'pg_data');
    await nextTick();
    document.body.querySelector<HTMLFormElement>('[data-testid="create-volume-form"]')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    expect(createVolBody).toEqual({ node_id: NODE_1, name: 'pg_data', driver: 'local' });

    await shell.find('[data-testid="res-toggle-networks"]').trigger('click');
    await flushPromises();
    await shell.find('[data-testid="open-resource-create-btn"]').trigger('click');
    await nextTick();
    setField('[data-testid="create-network-name"]', 'mesh-net');
    await nextTick();
    document.body.querySelector<HTMLFormElement>('[data-testid="create-network-form"]')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    expect(createNetBody).toMatchObject({ node_id: NODE_1, name: 'mesh-net', driver: 'bridge' });

    // 4. Viewer role hides all mutating primary CTAs across sections
    auth.setSession('jwt-view', makeUser('viewer'));
    await flushPromises();
    expect(shell.findAll('.btn-primary')).toHaveLength(0);
    await shell.find('[data-testid="wl-section-stacks"]').trigger('click');
    await flushPromises();
    expect(shell.findAll('.btn-primary')).toHaveLength(0);

    shell.unmount();
  });

  it('Class 2: StacksTab bind-mount reconcile selects optional registry_ids and exposes canonical 4-Eyes helper', async () => {
    useAuthStore().setSession('jwt-adm', makeUser('admin'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/workloads?section=stacks');
    await router.isReady();

    const bindStack = makeStack({
      id: STACK_1,
      name: 'priv-bind-stack',
      normalized_spec: {
        services: {
          app: {
            image: 'ghcr.io/org/priv:1.0',
            command: [],
            environment: {},
            ports: [],
            volumes: [{ kind: 'bind', source: '/srv/data', target: '/data', read_only: true }],
            networks: [],
            restart_policy: null,
            replicas: 1,
            labels: {},
            memory_limit_bytes: null,
            nano_cpus: null,
          },
        },
        volumes: {},
        networks: {},
      },
    });

    let recHeaders: Headers | null = null;
    let recBody: Record<string, unknown> | null = null;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);
      if (url.includes('/api/v1/auth/step-up') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        return jsonRes({ data: { step_up_token: `sup-${body.action}` }, meta: { request_id: 'r-su' } });
      }
      if (url.includes(`/api/v1/workloads/docker/stacks/${STACK_1}/reconcile`) && method === 'POST') {
        recHeaders = headers;
        recBody = JSON.parse(String(init?.body ?? '{}'));
        return jsonRes({
          data: {
            stack: bindStack,
            report: { stack_name: 'priv-bind-stack', spec_sha256: bindStack.spec_sha256, services: [], status: 'running' },
          },
          meta: { request_id: 'r-rec' },
        });
      }
      if (url.includes('/api/v1/workloads/docker/stacks')) {
        return jsonRes({ data: [bindStack], meta: { request_id: 'r-stk', has_more: false } });
      }
      if (url.includes('/api/v1/workloads/registries')) {
        return jsonRes({ data: [makeRegistry()], meta: { request_id: 'r-reg', has_more: false } });
      }
      if (url.includes('/api/v1/hosts')) {
        return jsonRes({ data: [makeHost(NODE_1, 'docker-01', 'docker', 'online')], meta: { request_id: 'r-h' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const shell = mount(AppShell, { global: { plugins: [router] }, attachTo: document.body });
    await flushPromises();

    await shell.find('[data-testid="stack-reconcile-btn"]').trigger('click');
    await nextTick();

    setCheck(`[data-testid="reconcile-registry-${REG_1}"]`, true);
    setField('[data-testid="reconcile-approval-id-input"]', APPROVAL_UUID);
    await nextTick();

    document.body.querySelector<HTMLButtonElement>('[data-testid="toggle-reconcile-approval-helper-btn"]')?.click();
    await nextTick();
    const helperText = document.body.querySelector('[data-testid="reconcile-approval-helper"]')?.textContent ?? '';
    expect(helperText).toContain('docker.stack.bind_mount');
    expect(helperText).toContain(STACK_1);
    expect(helperText).toContain(
      `{"registry_ids":["${REG_1}"],"spec_sha256":"${bindStack.spec_sha256}","stack_id":"${STACK_1}"}`,
    );

    document.body.querySelector<HTMLFormElement>('[data-testid="stack-bind-reconcile-form"]')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    await submitStepUpOtp('334455');

    expect(recBody).toEqual({ registry_ids: [REG_1] });
    expect((recHeaders as Headers | null)?.get('X-Step-Up-Token')).toBe('sup-stack.deploy_bind_mounts');
    expect((recHeaders as Headers | null)?.get('X-Approval-Request-Id')).toBe(APPROVAL_UUID);

    shell.unmount();
  });
});
