import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { nextTick } from 'vue';
import ui from '@nuxt/ui/vue-plugin';
import { createAppRouter } from '@/router';
import { SOLO_DIRECT_CONFIRMATION_TOKEN } from '@/api/governance';
import {
  ACTION_DOCKER_CONTAINER_BIND_MOUNT,
  ACTION_DOCKER_STACK_BIND_MOUNT,
  ACTION_DOCKER_STACK_REMOVE_VOLUMES,
  COMPOSE_ACTION,
  COMPOSE_DEPLOY_STATUS,
  COMPOSE_ENV_MODE,
  CONTAINER_SHELL_PRESET,
  DOCKER_MOUNT_KIND,
  DOCKER_PORT_PROTOCOL,
  DOCKER_PULL_POLICY,
  DOCKER_RESTART_POLICY,
  DOCKER_STACK_KIND,
  buildContainerExecWsUrl,
  createDockerContainer,
  getComposeDeployLog,
  recreateDockerContainer,
  runComposeStackAction,
  upsertComposeStack,
} from '@/api/dockerOps';
import type { DockerStackDto, WorkloadSummary } from '@/api/workloads';
import type { HostDeepTelemetrySnapshot, HostSummaryDto } from '@/api/hosts';
import type { ContainerRegistryDto } from '@/api/registries';
import { useContainerExec } from '@/composables/useContainerExec';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore, type AuthUserProfile } from '@/stores/authStore';
import { useTerminalStore } from '@/stores/terminalStore';
import CreateContainerModal from '@/components/workloads/CreateContainerModal.vue';
import RecreateContainerModal from '@/components/workloads/RecreateContainerModal.vue';
import ComposeStudioModal from '@/components/workloads/ComposeStudioModal.vue';
import StacksTab from '@/components/workloads/StacksTab.vue';
import HostDeepTelemetryModal from '@/components/hosts/HostDeepTelemetryModal.vue';
import TerminalBottomDock from '@/components/layout/TerminalBottomDock.vue';
import WorkloadsView from '@/views/WorkloadsView.vue';

const WS_ID = 'aaaaaaaa-1111-4222-8333-444444444401';
const NODE_1 = '11111111-2222-4333-8444-555555555501';
const STACK_1 = '22222222-3333-4444-8555-666666666601';
const STACK_LEGACY = '22222222-3333-4444-8555-666666666602';
const REG_1 = '33333333-4444-4555-8666-777777777701';
const SHA_A = 'a'.repeat(64);
const SHA_B = 'b'.repeat(64);

const jsonRes = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });

class StubWebSocket {
  static instances: StubWebSocket[] = [];
  readonly url: string;
  readonly protocols?: string | string[];
  readyState = 1;
  onopen: ((ev: Event) => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  onclose: ((ev: CloseEvent) => void) | null = null;

  constructor(url: string, protocols?: string | string[]) {
    this.url = url;
    this.protocols = protocols;
    StubWebSocket.instances.push(this);
    queueMicrotask(() => this.onopen?.(new Event('open')));
  }

  send(): void {}
  close(): void {
    this.readyState = 3;
    this.onclose?.({ code: 1000 } as CloseEvent);
  }
}

function makeProfile(overrides: Partial<AuthUserProfile> = {}): AuthUserProfile {
  const role = overrides.role ?? 'admin';
  const governance_mode = overrides.governance_mode ?? 'solo_devops';
  const require_mfa = overrides.require_mfa ?? false;
  return {
    id: 'u-solo-1',
    email: 'solo@local',
    display_name: 'Solo Operator',
    role,
    workspace_id: WS_ID,
    totp_enabled: overrides.totp_enabled ?? false,
    is_superadmin: false,
    governance_mode,
    active_admin_count: 1,
    require_mfa,
    workspaces: [
      {
        id: WS_ID,
        slug: 'primary',
        name: 'Primary Ops',
        role,
        governance_mode,
        active_admin_count: 1,
        require_mfa,
      },
    ],
    ...overrides,
  };
}

function makeHost(overrides: Partial<HostSummaryDto> = {}): HostSummaryDto {
  return {
    id: NODE_1,
    workspace_id: WS_ID,
    cluster_id: null,
    hostname: 'docker-edge-01',
    runtime_kind: 'docker',
    status: 'online',
    agent_version: '0.11.0',
    os_arch: 'linux/amd64',
    host_shell_enabled: false,
    last_heartbeat_at: '2026-12-10T03:00:00Z',
    checked_at: '2026-12-10T03:00:00Z',
    metadata: {},
    tunnel_connected: true,
    tunnel_rtt_ms: 4,
    dropped_logs_total: 0,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-10T03:00:00Z',
    ...overrides,
  };
}

function makeRegistry(): ContainerRegistryDto {
  return {
    id: REG_1,
    workspace_id: WS_ID,
    name: 'ghcr-prod',
    server_address: 'ghcr.io',
    username: 'ci-puller',
    has_credentials: true,
    credentials_key_version: 1,
    tls_verify: true,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-01T00:00:00Z',
  };
}

function makeContainerWorkload(overrides: Partial<WorkloadSummary> = {}): WorkloadSummary {
  return {
    id: `container:${NODE_1}:ctr-alpine-01`,
    runtime: 'docker',
    kind: 'container',
    name: 'edge-nginx',
    namespace: null,
    node_id: NODE_1,
    node_name: 'docker-edge-01',
    image: 'nginx:1.27-alpine',
    status: 'running',
    replicas_desired: null,
    replicas_ready: null,
    created_at: '2026-12-10T02:00:00Z',
    ...overrides,
  };
}

function makeComposeStack(overrides: Partial<DockerStackDto> = {}): DockerStackDto {
  return {
    id: STACK_1,
    workspace_id: WS_ID,
    node_id: NODE_1,
    name: 'edge-compose',
    stack_kind: DOCKER_STACK_KIND.COMPOSE_YAML,
    compose_yaml: 'services:\n  web:\n    image: nginx:1.27-alpine\n    ports:\n      - "8080:80"\n',
    normalized_spec: { services: {}, volumes: {}, networks: {} },
    spec_sha256: SHA_A,
    status: 'running',
    services_count: 1,
    env_keys: ['APP_ENV', 'DB_TOKEN'],
    has_env: true,
    last_deploy_status: COMPOSE_DEPLOY_STATUS.SUCCEEDED,
    last_deployed_at: '2026-12-10T03:30:00Z',
    last_error: null,
    last_reconciled_at: '2026-12-10T03:30:00Z',
    locked_until: null,
    created_at: '2026-12-10T01:00:00Z',
    updated_at: '2026-12-10T03:30:00Z',
    ...overrides,
  };
}

function makeDeepTelemetry(): HostDeepTelemetrySnapshot {
  return {
    checked_at: '2026-12-10T03:55:00Z',
    cpu_model: 'AMD EPYC',
    logical_cores: 4,
    per_core_pct: [12, 18, 10, 9],
    load_1m: 0.35,
    load_5m: 0.25,
    load_15m: 0.15,
    uptime_secs: 86_400,
    kernel_version: '6.8.0',
    os_pretty_name: 'Ubuntu 24.04',
    mem_total_bytes: 8 * 1024 ** 3,
    mem_used_bytes: 2 * 1024 ** 3,
    mem_available_bytes: 6 * 1024 ** 3,
    mem_buffers_bytes: 128 * 1024 ** 2,
    mem_cached_bytes: 512 * 1024 ** 2,
    swap_total_bytes: 0,
    swap_used_bytes: 0,
    mounts: [],
    disk_io: [],
    network_interfaces: [],
    listening_ports: [],
    top_processes: [],
    thermal_zones: [],
    docker_available: true,
    containers: [
      {
        container_id: 'abcdef1234567890',
        name: 'nginx-alpine',
        image: 'nginx:1.27-alpine',
        state: 'running',
        cpu_pct: 1.5,
        mem_usage_bytes: 32 * 1024 ** 2,
        mem_limit_bytes: 512 * 1024 ** 2,
        net_rx_bytes: 1024,
        net_tx_bytes: 2048,
        block_read_bytes: 0,
        block_write_bytes: 0,
        pids: 4,
      },
      {
        container_id: 'stopped0000111122',
        name: 'batch-worker',
        image: 'alpine:3.20',
        state: 'exited',
        cpu_pct: 0,
        mem_usage_bytes: 0,
        mem_limit_bytes: 256 * 1024 ** 2,
        net_rx_bytes: 0,
        net_tx_bytes: 0,
        block_read_bytes: 0,
        block_write_bytes: 0,
        pids: 0,
      },
    ],
  };
}

describe('Stage 5 M3 Wave 3C — Docker Container Ops, 1-Click Shell & Compose YAML Studio', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    localStorage.clear();
    sessionStorage.clear();
    document.body.innerHTML = '';
    StubWebSocket.instances = [];
    vi.stubGlobal('WebSocket', StubWebSocket as unknown as typeof WebSocket);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    document.body.innerHTML = '';
  });

  // =========================================================================
  // Class 1: Contract & Happy Paths
  // =========================================================================

  it('Class 1A: dockerOps API client serializes exact Rust endpoints/DTOs and omits SOLO_DIRECT_CONFIRMATION_TOKEN', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-solo', makeProfile());
    const calls: { url: string; method: string; headers: Headers; body: unknown }[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);
      const body = init?.body ? JSON.parse(String(init.body)) : null;
      calls.push({ url, method, headers, body });

      if (url.endsWith('/api/v1/workloads/docker/containers') && method === 'POST') {
        return jsonRes({
          data: { id: 'ctr-new-1', name: 'api-svc', image: 'nginx:1.27-alpine', started: true, state: 'running', warnings: [] },
          meta: { request_id: 'r-create' },
        }, 201);
      }
      if (url.includes('/recreate') && method === 'POST') {
        return jsonRes({
          data: {
            old_container_id: 'ctr-old-1',
            new_container_id: 'ctr-new-2',
            name: 'edge-nginx',
            image: 'nginx:1.28-alpine',
            recreated: true,
            rolled_back: false,
            was_running: true,
            warnings: [],
          },
          meta: { request_id: 'r-rec' },
        });
      }
      if (url.endsWith('/api/v1/workloads/docker/stacks/compose') && method === 'POST') {
        return jsonRes({
          data: {
            stack: makeComposeStack(),
            result: null,
            validation: { service_names: ['web'], images: ['nginx:1.27-alpine'], bind_sources: [] },
          },
          meta: { request_id: 'r-ups' },
        });
      }
      if (url.includes(`/api/v1/workloads/docker/stacks/${STACK_1}/compose/`) && method === 'POST') {
        return jsonRes({
          data: {
            stack_name: 'edge-compose',
            action: COMPOSE_ACTION.PS,
            status: COMPOSE_DEPLOY_STATUS.SUCCEEDED,
            exit_code: 0,
            output: 'web Up 5m',
            truncated: false,
            services: [],
            duration_ms: 42,
          },
          meta: { request_id: 'r-act' },
        });
      }
      if (url.includes(`/api/v1/workloads/docker/stacks/${STACK_1}/deploy-log`)) {
        return jsonRes({
          data: {
            id: STACK_1,
            name: 'edge-compose',
            stack_kind: DOCKER_STACK_KIND.COMPOSE_YAML,
            status: 'running',
            last_deploy_status: COMPOSE_DEPLOY_STATUS.SUCCEEDED,
            last_deploy_log: 'Container edge-compose-web-1 Started',
            last_deployed_at: '2026-12-10T03:30:00Z',
            env_keys: ['APP_ENV'],
            has_env: true,
          },
          meta: { request_id: 'r-log' },
        });
      }
      return jsonRes({ data: null, meta: { request_id: 'r-0' } });
    });

    await createDockerContainer(
      {
        node_id: NODE_1,
        name: 'api-svc',
        image: 'nginx:1.27-alpine',
        pull_policy: DOCKER_PULL_POLICY.MISSING,
        restart_policy: DOCKER_RESTART_POLICY.UNLESS_STOPPED,
        ports: [{ container_port: 80, host_port: 8080, protocol: DOCKER_PORT_PROTOCOL.TCP }],
        mounts: [{ kind: DOCKER_MOUNT_KIND.VOLUME, source: 'web-data', target: '/usr/share/nginx/html', read_only: false }],
      },
      SOLO_DIRECT_CONFIRMATION_TOKEN,
    );

    await recreateDockerContainer(
      `${NODE_1}:ctr-old-1`,
      { new_image: 'nginx:1.28-alpine', pull_image: true, allow_bind_mounts: false },
      SOLO_DIRECT_CONFIRMATION_TOKEN,
    );

    await upsertComposeStack(
      {
        node_id: NODE_1,
        name: 'edge-compose',
        compose_yaml: 'services:\n  web:\n    image: nginx:1.27-alpine\n',
        env_mode: COMPOSE_ENV_MODE.KEEP,
        env_entries: [],
        deploy: false,
      },
      SOLO_DIRECT_CONFIRMATION_TOKEN,
    );

    await runComposeStackAction(STACK_1, COMPOSE_ACTION.PS, {}, SOLO_DIRECT_CONFIRMATION_TOKEN);
    const deployLog = await getComposeDeployLog(STACK_1);

    expect(deployLog.data.last_deploy_log).toContain('Started');
    expect(calls).toHaveLength(5);
    for (const c of calls) {
      expect(c.headers.get('X-Step-Up-Token')).toBeNull();
      expect(c.headers.get('X-Workspace-Id')).toBe(WS_ID);
    }

    // Verify WS URL builder maps auto/bash/sh -> ?shell= and ash/zsh -> ?cmd=
    const autoUrl = buildContainerExecWsUrl({
      workspaceId: WS_ID,
      containerId: 'ctr-1',
      nodeId: NODE_1,
      shellPreset: CONTAINER_SHELL_PRESET.AUTO,
    });
    expect(autoUrl).toContain('/api/v1/workloads/docker/ctr-1/exec?');
    expect(autoUrl).toContain(`node_id=${NODE_1}`);
    expect(autoUrl).toContain('shell=auto');
    expect(autoUrl).not.toContain('cmd=');

    const shUrl = buildContainerExecWsUrl({
      workspaceId: WS_ID,
      containerId: 'ctr-1',
      nodeId: NODE_1,
      shellPreset: CONTAINER_SHELL_PRESET.SH,
    });
    expect(shUrl).toContain('shell=sh');

    const ashUrl = buildContainerExecWsUrl({
      workspaceId: WS_ID,
      containerId: 'ctr-1',
      nodeId: NODE_1,
      shellPreset: CONTAINER_SHELL_PRESET.ASH,
    });
    expect(ashUrl).toContain('cmd=%2Fbin%2Fash+-i');
    expect(ashUrl).not.toContain('shell=ash');
  });

  it('Class 1B: CreateContainerModal serializes ports, mounts, env, pull policy and executes 1-click Solo submit without X-Step-Up-Token', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-solo', makeProfile());
    const app = useAppStore();
    const stepUpSpy = vi.spyOn(app, 'requestStepUp');
    const submitted: { headers: Headers; body: Record<string, unknown> }[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith('/api/v1/workloads/docker/containers') && init?.method === 'POST') {
        submitted.push({
          headers: new Headers(init.headers),
          body: JSON.parse(String(init.body)),
        });
        return jsonRes({
          data: { id: 'ctr-created-1', name: 'my-web', image: 'nginx:1.27-alpine', started: true, state: 'running', warnings: [] },
          meta: { request_id: 'r-c1' },
        }, 201);
      }
      return jsonRes({ data: [], meta: { request_id: 'r-0' } });
    });

    const wrapper = mount(CreateContainerModal, {
      props: {
        open: true,
        dockerNodes: [makeHost()],
        registries: [makeRegistry()],
        requireFourEyes: false,
      },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await nextTick();

    await wrapper.find('[data-testid="create-ctr-name-input"]').setValue('my-web');
    await wrapper.find('[data-testid="create-ctr-image-input"]').setValue('nginx:1.27-alpine');
    await wrapper.find('[data-testid="create-ctr-pull-policy-select"]').setValue(DOCKER_PULL_POLICY.ALWAYS);

    // Add an environment variable (synthetically assembled value)
    await wrapper.find('[data-testid="create-ctr-add-env-btn"]').trigger('click');
    await wrapper.find('[data-testid="create-ctr-env-key-0"]').setValue('APP_MODE');
    const syntheticVal = ['val', 'demo', '42'].join('_');
    await wrapper.find('[data-testid="create-ctr-env-val-0"]').setValue(syntheticVal);

    // Add a port mapping
    await wrapper.find('[data-testid="create-ctr-add-port-btn"]').trigger('click');
    await wrapper.find('[data-testid="create-ctr-port-host-0"]').setValue('8088');
    await wrapper.find('[data-testid="create-ctr-port-container-0"]').setValue('80');

    // Add a named volume mount
    await wrapper.find('[data-testid="create-ctr-add-mount-btn"]').trigger('click');
    await wrapper.find('[data-testid="create-ctr-mount-source-0"]').setValue('web-vol');
    await wrapper.find('[data-testid="create-ctr-mount-target-0"]').setValue('/data');

    await wrapper.find('[data-testid="create-ctr-form"]').trigger('submit');
    await flushPromises();

    expect(stepUpSpy).not.toHaveBeenCalled();
    expect(submitted).toHaveLength(1);
    expect(submitted[0].headers.get('X-Step-Up-Token')).toBeNull();
    expect(submitted[0].body).toMatchObject({
      node_id: NODE_1,
      name: 'my-web',
      image: 'nginx:1.27-alpine',
      pull_policy: DOCKER_PULL_POLICY.ALWAYS,
      start: true,
      env: [{ key: 'APP_MODE', value: syntheticVal }],
      ports: [{ container_port: 80, host_port: 8088, protocol: DOCKER_PORT_PROTOCOL.TCP }],
      mounts: [{ kind: DOCKER_MOUNT_KIND.VOLUME, source: 'web-vol', target: '/data', read_only: false }],
    });
    expect(wrapper.emitted('created')).toHaveLength(1);
    wrapper.unmount();
  });

  it('Class 1C: RecreateContainerModal submits new_image, pull_image, allow_bind_mounts and renders summary safely with empty warnings', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-solo', makeProfile());
    const submitted: { url: string; headers: Headers; body: Record<string, unknown> }[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes('/recreate') && init?.method === 'POST') {
        submitted.push({
          url,
          headers: new Headers(init.headers),
          body: JSON.parse(String(init.body)),
        });
        return jsonRes({
          data: {
            old_container_id: 'ctr-alpine-01',
            new_container_id: 'ctr-alpine-02',
            name: 'edge-nginx',
            image: 'nginx:1.28-alpine',
            recreated: true,
            rolled_back: false,
            was_running: true,
            warnings: [],
          },
          meta: { request_id: 'r-rec-ok' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-0' } });
    });

    const wrapper = mount(RecreateContainerModal, {
      props: {
        open: true,
        workload: makeContainerWorkload(),
        registries: [makeRegistry()],
        requireFourEyes: false,
      },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await nextTick();

    await wrapper.find('[data-testid="recreate-new-image-input"]').setValue('nginx:1.28-alpine');
    await wrapper.find('[data-testid="recreate-allow-binds-checkbox"]').setValue(true);
    await wrapper.find('[data-testid="recreate-ctr-form"]').trigger('submit');
    await flushPromises();

    expect(submitted).toHaveLength(1);
    expect(submitted[0].headers.get('X-Step-Up-Token')).toBeNull();
    expect(submitted[0].body).toMatchObject({
      new_image: 'nginx:1.28-alpine',
      pull_image: true,
      allow_bind_mounts: true,
    });
    expect(wrapper.find('[data-testid="recreate-summary-card"]').text()).toContain('ctr-alpine-02');
    expect(wrapper.emitted('recreated')).toHaveLength(1);
    wrapper.unmount();
  });

  it('Class 1D: ComposeStudioModal supports line-numbered YAML, .env keep|replace|clear, Save & Deploy, and Deploy Log rendering', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-solo', makeProfile());
    const upsertBodies: Record<string, unknown>[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.endsWith('/api/v1/workloads/docker/stacks/compose') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        upsertBodies.push(body);
        return jsonRes({
          data: {
            stack: makeComposeStack({
              spec_sha256: SHA_B,
              env_keys: body.env_mode === COMPOSE_ENV_MODE.CLEAR ? [] : ['APP_ENV', 'API_PORT'],
              has_env: body.env_mode !== COMPOSE_ENV_MODE.CLEAR,
            }),
            result: body.deploy
              ? {
                  stack_name: 'edge-compose',
                  action: COMPOSE_ACTION.UP,
                  status: COMPOSE_DEPLOY_STATUS.SUCCEEDED,
                  exit_code: 0,
                  output: 'Network edge_default Created\nContainer edge-web-1 Started',
                  truncated: false,
                  services: [
                    {
                      service: 'web',
                      container_name: 'edge-web-1',
                      container_id: 'c1234567890ab',
                      image: 'nginx:1.27-alpine',
                      state: 'running',
                      status: 'Up 2s',
                      ports: ['8080->80/tcp'],
                      health: 'healthy',
                    },
                  ],
                  duration_ms: 610,
                }
              : null,
            validation: { service_names: ['web'], images: ['nginx:1.27-alpine'], bind_sources: [] },
          },
          meta: { request_id: 'r-ups-1' },
        });
      }
      if (url.includes(`/api/v1/workloads/docker/stacks/${STACK_1}/deploy-log`)) {
        return jsonRes({
          data: {
            id: STACK_1,
            name: 'edge-compose',
            stack_kind: DOCKER_STACK_KIND.COMPOSE_YAML,
            status: 'running',
            last_deploy_status: COMPOSE_DEPLOY_STATUS.SUCCEEDED,
            last_deploy_log: 'Pulling web...\nContainer edge-web-1 Started',
            last_deployed_at: '2026-12-10T03:45:00Z',
            env_keys: ['APP_ENV', 'DB_TOKEN'],
            has_env: true,
          },
          meta: { request_id: 'r-dl-1' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-0' } });
    });

    const wrapper = mount(ComposeStudioModal, {
      props: {
        open: true,
        dockerNodes: [makeHost()],
        registries: [makeRegistry()],
        initialStack: makeComposeStack(),
        requireFourEyes: false,
      },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await flushPromises();

    // Line-numbered gutter reflects YAML lines and displays existing encrypted .env keys (never plaintext!)
    expect(wrapper.find('[data-testid="compose-yaml-gutter"]').text()).toContain('1\n2\n3');
    expect(wrapper.text()).toContain('APP_ENV');
    expect(wrapper.text()).toContain('DB_TOKEN');

    // Switch .env mode to replace, add a key/value, and click Save & Deploy
    await wrapper.find('[data-testid="compose-env-mode-replace"]').trigger('click');
    await wrapper.find('[data-testid="compose-env-add-btn"]').trigger('click');
    const keyInputs = wrapper.findAll('[data-testid^="compose-env-key-"]');
    const valInputs = wrapper.findAll('[data-testid^="compose-env-val-"]');
    await keyInputs[keyInputs.length - 1].setValue('API_PORT');
    await valInputs[valInputs.length - 1].setValue('9090');

    await wrapper.find('[data-testid="compose-save-deploy-btn"]').trigger('click');
    await flushPromises();

    expect(upsertBodies).toHaveLength(1);
    expect(upsertBodies[0].deploy).toBe(true);
    expect(upsertBodies[0].env_mode).toBe(COMPOSE_ENV_MODE.REPLACE);
    expect(wrapper.find('[data-testid="compose-deploy-log-output"]').text()).toContain('Container edge-web-1 Started');
    expect(wrapper.text()).toContain('web');

    // Switch back to editor tab, select clear mode, and Save Draft -> env_entries MUST be []
    await wrapper.find('[data-testid="compose-tab-editor"]').trigger('click');
    await nextTick();
    await wrapper.find('[data-testid="compose-env-mode-clear"]').trigger('click');
    await wrapper.find('[data-testid="compose-save-draft-btn"]').trigger('click');
    await flushPromises();

    expect(upsertBodies[1].deploy).toBe(false);
    expect(upsertBodies[1].env_mode).toBe(COMPOSE_ENV_MODE.CLEAR);
    expect(upsertBodies[1].env_entries).toEqual([]);
    wrapper.unmount();
  });

  it('Class 1E: useContainerExec 1-click Solo shell uses ?shell=auto without StepUp modal, switches to /bin/sh in TerminalBottomDock, and HostDeepTelemetryModal emits open-shell', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-solo', makeProfile());
    const app = useAppStore();
    const stepUpSpy = vi.spyOn(app, 'requestStepUp');
    const termStore = useTerminalStore();
    const ticketCalls: { body: Record<string, unknown>; stepUpHeader: string | null }[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url === '/api/v1/auth/ws-ticket') {
        ticketCalls.push({
          body: JSON.parse(String(init?.body ?? '{}')),
          stepUpHeader: new Headers(init?.headers).get('X-Step-Up-Token'),
        });
        return jsonRes({ data: { ticket: `wst-solo-${ticketCalls.length}` }, meta: { request_id: 'r-ws' } });
      }
      if (url.includes('/telemetry/deep')) {
        return jsonRes({ data: makeDeepTelemetry(), meta: { request_id: 'r-tel' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-0' } });
    });

    // 1. Direct composable 1-click shell
    const { openDockerContainerShell } = useContainerExec();
    const opened = await openDockerContainerShell({
      nodeId: NODE_1,
      containerId: 'ctr-alpine-01',
      containerName: 'edge-nginx',
    });
    expect(opened).toBe(true);
    expect(stepUpSpy).not.toHaveBeenCalled();
    expect(ticketCalls).toHaveLength(1);
    expect(ticketCalls[0].stepUpHeader).toBeNull();
    expect(termStore.activeTab?.wsUrl).toContain(`node_id=${NODE_1}`);
    expect(termStore.activeTab?.wsUrl).toContain('shell=auto');

    // 2. Shell switcher inside TerminalBottomDock switches to /bin/sh
    const dock = mount(TerminalBottomDock, { global: { plugins: [ui] } });
    await nextTick();
    const switcher = dock.find('[data-testid="dock-shell-preset-select"]');
    expect(switcher.exists()).toBe(true);
    await switcher.setValue(CONTAINER_SHELL_PRESET.SH);
    await flushPromises();
    expect(termStore.activeTab?.wsUrl).toContain('shell=sh');
    expect(ticketCalls).toHaveLength(2);
    dock.unmount();

    // 3. HostDeepTelemetryModal Containers Live table -> dedicated Shell button emits open-shell
    const tele = mount(HostDeepTelemetryModal, {
      props: { open: true, host: makeHost() },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await flushPromises();
    await tele.find('[data-testid="deep-tab-containers"]').trigger('click');
    await nextTick();

    const runningShellBtn = tele.find('[data-testid="telemetry-container-shell-btn-abcdef1234567890"]');
    const stoppedShellBtn = tele.find('[data-testid="telemetry-container-shell-btn-stopped0000111122"]');
    expect(runningShellBtn.exists()).toBe(true);
    expect(stoppedShellBtn.attributes('disabled')).toBeDefined();

    await runningShellBtn.trigger('click');
    await flushPromises();

    const emitted = tele.emitted('open-shell');
    expect(emitted).toBeTruthy();
    expect(emitted?.[0]?.[0]).toEqual({
      nodeId: NODE_1,
      containerId: 'abcdef1234567890',
      containerName: 'nginx-alpine',
    });
    expect(termStore.tabs.some((t) => t.wsUrl.includes('abcdef1234567890') && t.wsUrl.includes('shell=auto'))).toBe(true);
    tele.unmount();
  });

  // =========================================================================
  // Class 2: Adversarial & Failure Paths
  // =========================================================================

  it('Class 2A: ComposeStudioModal surfaces 409 Conflict reload banner and Compose AST 400/422 errors while preserving draft', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-solo', makeProfile());
    let mode: 'conflict' | 'ast_error' = 'conflict';
    let reloaded = false;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.endsWith('/api/v1/workloads/docker/stacks/compose') && method === 'POST') {
        if (mode === 'conflict') {
          return jsonRes({ error: { code: 'CONFLICT', message: 'stack spec changed concurrently', request_id: 'r-409' } }, 409);
        }
        return jsonRes({ error: { code: 'UNPROCESSABLE_ENTITY', message: 'Compose AST rejected privileged: true', request_id: 'r-422' } }, 422);
      }
      if (url.endsWith(`/api/v1/workloads/docker/stacks/${STACK_1}`) && method === 'GET') {
        reloaded = true;
        return jsonRes({
          data: makeComposeStack({
            compose_yaml: 'services:\n  web:\n    image: nginx:1.28-alpine\n',
            spec_sha256: SHA_B,
          }),
          meta: { request_id: 'r-get' },
        });
      }
      if (url.includes('/deploy-log')) {
        return jsonRes({
          data: {
            id: STACK_1,
            name: 'edge-compose',
            stack_kind: DOCKER_STACK_KIND.COMPOSE_YAML,
            status: 'running',
            last_deploy_status: COMPOSE_DEPLOY_STATUS.SUCCEEDED,
            last_deploy_log: 'ok',
            last_deployed_at: '2026-12-10T03:45:00Z',
            env_keys: ['APP_ENV'],
            has_env: true,
          },
          meta: { request_id: 'r-dl' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-0' } });
    });

    const wrapper = mount(ComposeStudioModal, {
      props: {
        open: true,
        dockerNodes: [makeHost()],
        registries: [],
        initialStack: makeComposeStack(),
        requireFourEyes: false,
      },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await flushPromises();

    // 1. Trigger 409 Conflict -> conflict banner + 1-click Reload Latest
    await wrapper.find('[data-testid="compose-yaml-textarea"]').setValue('services:\n  web:\n    image: caddy:2\n');
    await wrapper.find('[data-testid="compose-save-deploy-btn"]').trigger('click');
    await flushPromises();

    expect(wrapper.find('[data-testid="compose-studio-conflict-banner"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="compose-studio-conflict-banner"]').text()).toContain('concurrently');
    // Draft preserved before reload
    expect((wrapper.find('[data-testid="compose-yaml-textarea"]').element as HTMLTextAreaElement).value).toContain('caddy:2');

    // Click Reload Latest -> loads fresh server YAML
    await wrapper.find('[data-testid="compose-studio-reload-btn"]').trigger('click');
    await flushPromises();
    expect(reloaded).toBe(true);
    expect((wrapper.find('[data-testid="compose-yaml-textarea"]').element as HTMLTextAreaElement).value).toContain('nginx:1.28-alpine');

    // 2. Trigger Compose AST 422 -> inline alert banner + preserves draft
    mode = 'ast_error';
    await wrapper.find('[data-testid="compose-yaml-textarea"]').setValue('services:\n  bad:\n    privileged: true\n');
    await wrapper.find('[data-testid="compose-save-deploy-btn"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[role="alert"]').text()).toContain('privileged: true');
    expect((wrapper.find('[data-testid="compose-yaml-textarea"]').element as HTMLTextAreaElement).value).toContain('privileged: true');
    wrapper.unmount();
  });

  it('Class 2B: RecreateContainerModal surfaces 403 Forbidden bind-mount error cleanly', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-op', makeProfile({ role: 'operator', governance_mode: 'team_four_eyes' }));

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      if (String(input).includes('/recreate')) {
        return jsonRes({
          error: {
            code: 'FORBIDDEN',
            message: 'Container has host bind mounts; allow_bind_mounts=true with Admin authorization is required.',
            request_id: 'r-403',
          },
        }, 403);
      }
      return jsonRes({ data: [], meta: { request_id: 'r-0' } });
    });

    const wrapper = mount(RecreateContainerModal, {
      props: {
        open: true,
        workload: makeContainerWorkload(),
        registries: [],
        requireFourEyes: true,
      },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await nextTick();

    await wrapper.find('[data-testid="recreate-ctr-form"]').trigger('submit');
    await flushPromises();

    expect(wrapper.find('[role="alert"]').text()).toContain('allow_bind_mounts=true');
    wrapper.unmount();
  });

  it('Class 2C: StacksTab distinguishes compose_yaml vs legacy structured stacks and WorkloadsView wires Create/Recreate/Studio', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-solo', makeProfile());

    const tabWrap = mount(StacksTab, {
      props: {
        stacks: [
          makeComposeStack(),
          makeComposeStack({
            id: STACK_LEGACY,
            name: 'legacy-app',
            stack_kind: DOCKER_STACK_KIND.STRUCTURED,
            has_env: false,
            env_keys: [],
          }),
        ],
        dockerNodes: [makeHost()],
        registries: [],
        hostNames: new Map([[NODE_1, 'docker-edge-01']]),
        loading: false,
        error: null,
        isAdmin: true,
        isOperatorOrHigher: true,
        requireFourEyes: false,
        workspaceId: WS_ID,
      },
      global: { plugins: [ui], stubs: { 'router-link': true } },
    });
    await nextTick();

    expect(tabWrap.text()).toContain('Compose YAML');
    expect(tabWrap.text()).toContain('Structured');
    expect(tabWrap.find('[data-testid="stack-compose-studio-btn"]').exists()).toBe(true);
    expect(tabWrap.find('[data-testid="stack-deploy-log-btn"]').exists()).toBe(true);
    expect(tabWrap.find('[data-testid="stack-reconcile-btn"]').exists()).toBe(true);
    tabWrap.unmount();

    // WorkloadsView containers tab shows Create Container CTA (still <= 1 primary CTA) and Recreate row button
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/workloads/docker/stacks')) {
        return jsonRes({ data: [makeComposeStack()], meta: { request_id: 'r-s' } });
      }
      if (url.includes('/api/v1/workloads/registries')) {
        return jsonRes({ data: [makeRegistry()], meta: { request_id: 'r-r' } });
      }
      if (url.includes('/api/v1/workloads')) {
        return jsonRes({ data: { k8s_configured: false, items: [makeContainerWorkload()] }, meta: { request_id: 'r-w' } });
      }
      if (url.includes('/api/v1/hosts')) {
        return jsonRes({ data: [makeHost()], meta: { request_id: 'r-h' } });
      }
      if (url.includes('/api/v1/settings')) {
        return jsonRes({ data: { workspace_id: WS_ID, name: 'Ops', require_four_eyes: false }, meta: { request_id: 'r-set' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-0' } });
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/workloads?tab=containers');
    await router.isReady();

    const view = mount(WorkloadsView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();

    expect(view.findAll('.btn-primary').length).toBeLessThanOrEqual(1);
    expect(view.find('[data-testid="open-create-container-btn"]').exists()).toBe(true);
    const menuBtn = view.find(`[data-testid="wl-actions-menu-container:${NODE_1}:ctr-alpine-01"]`).element;
    menuBtn.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await flushPromises();
    await nextTick();
    expect(
      Array.from(document.body.querySelectorAll<HTMLElement>('[role="menuitem"]')).some((el) =>
        el.textContent?.includes('Recreate'),
      ),
    ).toBe(true);
    view.unmount();
  });

  // =========================================================================
  // Class 3: Concurrency, Double-Submit Guards & Epoch Races
  // =========================================================================

  it('Class 3A: Rapid double-clicks on Create, Recreate, and Compose Deploy dispatch only 1 in-flight request', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-solo', makeProfile());

    let createCount = 0;
    let recreateCount = 0;
    let deployCount = 0;
    const resolvers: Array<() => void> = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.endsWith('/api/v1/workloads/docker/containers') && method === 'POST') {
        createCount += 1;
        return new Promise<Response>((resolve) => {
          resolvers.push(() =>
            resolve(jsonRes({ data: { id: 'c-1', name: 'dup-ctr', image: 'alpine:3.20', started: true, state: 'running', warnings: [] }, meta: { request_id: 'r-1' } }, 201)),
          );
        });
      }
      if (url.includes('/recreate') && method === 'POST') {
        recreateCount += 1;
        return new Promise<Response>((resolve) => {
          resolvers.push(() =>
            resolve(jsonRes({ data: { old_container_id: 'ctr-alpine-01', new_container_id: 'c-2', name: 'edge-nginx', image: 'nginx:1.27-alpine', recreated: true, rolled_back: false, was_running: true, warnings: [] }, meta: { request_id: 'r-2' } })),
          );
        });
      }
      if (url.endsWith('/api/v1/workloads/docker/stacks/compose') && method === 'POST') {
        deployCount += 1;
        return new Promise<Response>((resolve) => {
          resolvers.push(() =>
            resolve(jsonRes({ data: { stack: makeComposeStack(), result: null, validation: { service_names: ['web'], images: ['nginx:1.27-alpine'], bind_sources: [] } }, meta: { request_id: 'r-3' } })),
          );
        });
      }
      return Promise.resolve(jsonRes({ data: { id: STACK_1, name: 'edge-compose', stack_kind: DOCKER_STACK_KIND.COMPOSE_YAML, status: 'running', last_deploy_status: COMPOSE_DEPLOY_STATUS.SUCCEEDED, last_deploy_log: 'ok', last_deployed_at: null, env_keys: [], has_env: false }, meta: { request_id: 'r-dl' } }));
    });

    // 1. CreateContainerModal double-submit
    const cWrap = mount(CreateContainerModal, {
      props: { open: true, dockerNodes: [makeHost()], registries: [], requireFourEyes: false },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await nextTick();
    await cWrap.find('[data-testid="create-ctr-name-input"]').setValue('dup-ctr');
    await cWrap.find('[data-testid="create-ctr-image-input"]').setValue('alpine:3.20');
    await cWrap.find('[data-testid="create-ctr-form"]').trigger('submit');
    await cWrap.find('[data-testid="create-ctr-form"]').trigger('submit');
    expect(createCount).toBe(1);

    // 2. RecreateContainerModal double-submit
    const rWrap = mount(RecreateContainerModal, {
      props: { open: true, workload: makeContainerWorkload(), registries: [], requireFourEyes: false },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await nextTick();
    await rWrap.find('[data-testid="recreate-ctr-form"]').trigger('submit');
    await rWrap.find('[data-testid="recreate-ctr-form"]').trigger('submit');
    expect(recreateCount).toBe(1);

    // 3. ComposeStudioModal double-submit
    const sWrap = mount(ComposeStudioModal, {
      props: { open: true, dockerNodes: [makeHost()], registries: [], initialStack: makeComposeStack(), requireFourEyes: false },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await flushPromises();
    await sWrap.find('[data-testid="compose-save-deploy-btn"]').trigger('click');
    await sWrap.find('[data-testid="compose-save-deploy-btn"]').trigger('click');
    expect(deployCount).toBe(1);

    for (const r of resolvers) r();
    await flushPromises();
    cWrap.unmount();
    rWrap.unmount();
    sWrap.unmount();
  });

  it('Class 3B: ComposeStudioModal ignores stale out-of-order getComposeDeployLog responses via dedicated epoch counter', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-solo', makeProfile());
    const logResolvers: Array<(res: Response) => void> = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      if (String(input).includes('/deploy-log')) {
        return new Promise<Response>((resolve) => {
          logResolvers.push(resolve);
        });
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-0' } }));
    });

    const wrapper = mount(ComposeStudioModal, {
      props: {
        open: true,
        dockerNodes: [makeHost()],
        registries: [],
        initialStack: makeComposeStack(),
        initialTab: 'log',
        requireFourEyes: false,
      },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await nextTick();
    expect(logResolvers).toHaveLength(1);

    // Trigger a second refresh before the first resolves
    await wrapper.find('[data-testid="compose-refresh-log-btn"]').trigger('click');
    await nextTick();
    expect(logResolvers).toHaveLength(2);

    // Resolve NEWER request #2 first
    logResolvers[1](jsonRes({
      data: {
        id: STACK_1,
        name: 'edge-compose',
        stack_kind: DOCKER_STACK_KIND.COMPOSE_YAML,
        status: 'running',
        last_deploy_status: COMPOSE_DEPLOY_STATUS.SUCCEEDED,
        last_deploy_log: 'FRESH_LOG_EPOCH_2',
        last_deployed_at: '2026-12-10T04:00:00Z',
        env_keys: ['APP_ENV'],
        has_env: true,
      },
      meta: { request_id: 'r-2' },
    }));
    await flushPromises();
    expect(wrapper.find('[data-testid="compose-deploy-log-output"]').text()).toContain('FRESH_LOG_EPOCH_2');

    // Now resolve STALE request #1 -> MUST NOT clobber FRESH_LOG_EPOCH_2
    logResolvers[0](jsonRes({
      data: {
        id: STACK_1,
        name: 'edge-compose',
        stack_kind: DOCKER_STACK_KIND.COMPOSE_YAML,
        status: 'failed',
        last_deploy_status: COMPOSE_DEPLOY_STATUS.FAILED,
        last_deploy_log: 'STALE_LOG_EPOCH_1',
        last_deployed_at: '2026-12-10T03:00:00Z',
        env_keys: [],
        has_env: false,
      },
      meta: { request_id: 'r-1' },
    }));
    await flushPromises();

    expect(wrapper.find('[data-testid="compose-deploy-log-output"]').text()).toContain('FRESH_LOG_EPOCH_2');
    expect(wrapper.find('[data-testid="compose-deploy-log-output"]').text()).not.toContain('STALE_LOG_EPOCH_1');
    wrapper.unmount();
  });

  it('Class 1F: useContainerExec enforces step-up in team_four_eyes & solo_devops+totp_enabled, and recreateDockerContainer normalizes stepUpTargetId', async () => {
    const auth = useAuthStore();
    const app = useAppStore();
    const termStore = useTerminalStore();

    const stepUpTeamTok = ['stepup', 'team', 'tok'].join('-');
    const stepUpSoloTotpTok = ['stepup', 'solo', 'totp'].join('-');
    const seenStepUpHeaders: Array<string | null> = [];
    const seenStepUpRequests: Array<{ action?: string; targetId?: string }> = [];

    const stepUpSpy = vi.spyOn(app, 'requestStepUp').mockImplementation(async (req) => {
      seenStepUpRequests.push({ action: req.action, targetId: req.targetId });
      return auth.governanceMode === 'team_four_eyes' ? stepUpTeamTok : stepUpSoloTotpTok;
    });

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const headers = new Headers(init?.headers);
      if (url.includes('/api/v1/auth/ws-ticket')) {
        seenStepUpHeaders.push(headers.get('X-Step-Up-Token'));
        return jsonRes({ data: { ticket: 'tkt-stepup-ok', expires_in_secs: 60 }, meta: { request_id: 'r-tkt' } });
      }
      if (url.includes('/recreate')) {
        if (!headers.get('X-Step-Up-Token')) {
          return jsonRes({ error: { code: 'STEP_UP_REQUIRED', message: 'Step-up required', request_id: 'r-su' } }, 403);
        }
        return jsonRes({
          data: {
            old_container_id: 'ctr-raw-id',
            new_container_id: 'ctr-new-id',
            name: 'edge-nginx',
            image: 'nginx:1.27-alpine',
            recreated: true,
            rolled_back: false,
            was_running: true,
            warnings: [],
          },
          meta: { request_id: 'r-ok' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-0' } });
    });

    const { openDockerContainerShell } = useContainerExec();

    // 1. team_four_eyes -> MUST invoke requestStepUp and forward real X-Step-Up-Token
    auth.setSession('jwt-team', makeProfile({ governance_mode: 'team_four_eyes', totp_enabled: false }));
    const okTeam = await openDockerContainerShell({
      nodeId: NODE_1,
      containerId: 'ctr-team-01',
      containerName: 'edge-team',
      shellPreset: CONTAINER_SHELL_PRESET.AUTO,
    });
    expect(okTeam).toBe(true);
    expect(stepUpSpy).toHaveBeenCalledTimes(1);
    expect(seenStepUpHeaders[0]).toBe(stepUpTeamTok);
    expect(seenStepUpHeaders[0]).not.toBe(SOLO_DIRECT_CONFIRMATION_TOKEN);

    // 2. solo_devops with totp_enabled=true -> MUST STILL invoke requestStepUp and forward real X-Step-Up-Token
    auth.setSession('jwt-solo-totp', makeProfile({ governance_mode: 'solo_devops', totp_enabled: true }));
    const okSoloTotp = await openDockerContainerShell({
      nodeId: NODE_1,
      containerId: 'ctr-totp-01',
      containerName: 'edge-totp',
      shellPreset: CONTAINER_SHELL_PRESET.SH,
    });
    expect(okSoloTotp).toBe(true);
    expect(stepUpSpy).toHaveBeenCalledTimes(2);
    expect(seenStepUpHeaders[1]).toBe(stepUpSoloTotpTok);
    expect(seenStepUpHeaders[1]).not.toBe(SOLO_DIRECT_CONFIRMATION_TOKEN);
    expect(termStore.tabs).toHaveLength(2);

    // 3. P2-2: recreateDockerContainer normalizes raw containerId into `${node_id}:${cid}` for stepUpTargetId
    const res = await recreateDockerContainer('ctr-raw-id', {
      node_id: NODE_1,
      allow_bind_mounts: true,
    });
    expect(res.data.recreated).toBe(true);
    const lastStepUp = seenStepUpRequests[seenStepUpRequests.length - 1];
    expect(lastStepUp?.action).toBe(ACTION_DOCKER_CONTAINER_BIND_MOUNT);
    expect(lastStepUp?.targetId).toBe(`${NODE_1}:ctr-raw-id`);
  });

  it('Class 2D: ComposeStudioModal 4-Eyes Down+remove_volumes 9-field payload, Operator pre-check, and existing-stack bind-mount target', async () => {
    const auth = useAuthStore();
    const app = useAppStore();
    auth.setSession('jwt-team-admin', makeProfile({ role: 'admin', governance_mode: 'team_four_eyes' }));

    const approvalPosts: Array<Record<string, unknown>> = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.includes('/deploy-log')) {
        return jsonRes({
          data: {
            id: STACK_1,
            name: 'edge-compose',
            stack_kind: DOCKER_STACK_KIND.COMPOSE_YAML,
            status: 'running',
            last_deploy_status: COMPOSE_DEPLOY_STATUS.SUCCEEDED,
            last_deploy_log: 'ok',
            last_deployed_at: '2026-12-10T03:30:00Z',
            env_keys: ['APP_ENV'],
            has_env: true,
          },
          meta: { request_id: 'r-dl' },
        });
      }
      if (url.includes('/api/v1/approvals') && method === 'GET') {
        return jsonRes({ data: [], meta: { request_id: 'r-al' } });
      }
      if (url.includes('/api/v1/approvals') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        approvalPosts.push(body);
        return jsonRes({
          data: {
            id: '99999999-1111-4222-8333-444444444401',
            action_kind: body.action_kind,
            target_id: body.target_id,
            status: 'pending',
            requested_by: 'u-solo-1',
            payload_sha256: SHA_B,
          },
          meta: { request_id: 'r-ap' },
        }, 201);
      }
      if (url.endsWith('/api/v1/workloads/docker/stacks/compose') && method === 'POST') {
        return jsonRes({
          error: {
            code: 'APPROVAL_REQUIRED',
            message: '4-Eyes approval required for Compose bind mounts.',
            details: { payload_sha256: SHA_B },
            request_id: 'r-fe',
          },
        }, 403);
      }
      if (url.includes('/compose/pull') && method === 'POST') {
        return jsonRes({
          data: {
            stack_name: 'edge-compose',
            action: COMPOSE_ACTION.PULL,
            status: COMPOSE_DEPLOY_STATUS.SUCCEEDED,
            exit_code: 0,
            output: 'Pulled latest images',
            truncated: false,
            duration_ms: 300,
            services: [],
          },
          meta: { request_id: 'r-pull' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-0' } });
    });

    const wrapper = mount(ComposeStudioModal, {
      props: {
        open: true,
        dockerNodes: [makeHost()],
        registries: [],
        initialStack: makeComposeStack(),
        requireFourEyes: true,
      },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await flushPromises();

    // 1. Bar is NOT shown on bind-mount-free stack when removeVolumesOnDown is false
    expect(wrapper.find('[data-testid="compose-request-approval-btn"]').exists()).toBe(false);

    // 2. Toggle Down + remove_volumes -> bar appears & button enabled with exact 9-field payload + stack.id target
    await wrapper.find('[data-testid="compose-down-remove-volumes-checkbox"]').setValue(true);
    await flushPromises();
    const reqBtn = wrapper.find('[data-testid="compose-request-approval-btn"]');
    expect(reqBtn.exists()).toBe(true);
    expect((reqBtn.element as HTMLButtonElement).disabled).toBe(false);
    await reqBtn.trigger('click');
    await flushPromises();

    expect(approvalPosts).toHaveLength(1);
    expect(approvalPosts[0].action_kind).toBe(ACTION_DOCKER_STACK_REMOVE_VOLUMES);
    expect(approvalPosts[0].target_id).toBe(STACK_1);
    expect(approvalPosts[0].payload).toEqual({
      node_id: NODE_1,
      stack_id: STACK_1,
      action: COMPOSE_ACTION.DOWN,
      spec_sha256: SHA_A,
      bind_sources: [],
      service: null,
      remove_volumes: true,
      remove_files: false,
      registry_ids: [],
    });

    // 3. Uncheck removeVolumesOnDown & upsert existing stack with bind mount -> target is `${node_id}:${name}` (NOT stack.id!)
    await wrapper.find('[data-testid="compose-down-remove-volumes-checkbox"]').setValue(false);
    await flushPromises();
    expect(wrapper.find('[data-testid="compose-request-approval-btn"]').exists()).toBe(false);

    await wrapper.find('[data-testid="compose-save-deploy-btn"]').trigger('click');
    await flushPromises();
    const bindReqBtn = wrapper.find('[data-testid="compose-request-approval-btn"]');
    expect(bindReqBtn.exists()).toBe(true);
    expect((bindReqBtn.element as HTMLButtonElement).disabled).toBe(false);
    await bindReqBtn.trigger('click');
    await flushPromises();

    expect(approvalPosts).toHaveLength(2);
    expect(approvalPosts[1].action_kind).toBe(ACTION_DOCKER_STACK_BIND_MOUNT);
    expect(approvalPosts[1].target_id).toBe(`${NODE_1}:edge-compose`);
    expect(approvalPosts[1].payload_sha256).toBe(SHA_B);

    // 4. Mutating stack action (Pull) emits action-completed for parent refresh
    await wrapper.find('[data-testid="compose-action-pull-btn"]').trigger('click');
    await flushPromises();
    expect(wrapper.emitted('action-completed')).toEqual([[STACK_1]]);
    wrapper.unmount();

    // 5. Operator clicking Down with removeVolumesOnDown=true is blocked BEFORE calling app.requestStepUp
    auth.setSession('jwt-team-op', makeProfile({ role: 'operator', governance_mode: 'team_four_eyes' }));
    const stepUpSpy = vi.spyOn(app, 'requestStepUp');
    const opWrap = mount(ComposeStudioModal, {
      props: {
        open: true,
        dockerNodes: [makeHost()],
        registries: [],
        initialStack: makeComposeStack(),
        requireFourEyes: true,
      },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await flushPromises();
    await opWrap.find('[data-testid="compose-down-remove-volumes-checkbox"]').setValue(true);
    await opWrap.find('[data-testid="compose-action-down-btn"]').trigger('click');
    await flushPromises();
    expect(stepUpSpy).not.toHaveBeenCalled();
    expect(opWrap.find('[data-testid="compose-studio-error"]').text()).toContain('Admin role is required');
    opWrap.unmount();
  });

  it('Class 3C: ComposeStudioModal blocks stale modal-open fetchDeployLog from clobbering Save & Deploy, masks dotenvPaste, and wipes secrets on close', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-solo', makeProfile());

    const initialLogResolvers: Array<(res: Response) => void> = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.includes('/deploy-log')) {
        return new Promise<Response>((resolve) => {
          initialLogResolvers.push(resolve);
        });
      }
      if (url.endsWith('/api/v1/workloads/docker/stacks/compose') && method === 'POST') {
        return Promise.resolve(jsonRes({
          data: {
            stack: makeComposeStack({
              spec_sha256: SHA_B,
              last_deploy_status: COMPOSE_DEPLOY_STATUS.SUCCEEDED,
              last_deployed_at: '2026-12-10T05:00:00Z',
              env_keys: ['FRESH_KEY'],
              has_env: true,
            }),
            result: {
              stack_name: 'edge-compose',
              action: COMPOSE_ACTION.UP,
              status: COMPOSE_DEPLOY_STATUS.SUCCEEDED,
              exit_code: 0,
              output: 'NEW_DEPLOY_OK',
              truncated: false,
              duration_ms: 420,
              services: [],
            },
            validation: { service_names: ['web'], images: ['nginx:1.27-alpine'], bind_sources: [] },
          },
          meta: { request_id: 'r-deploy' },
        }));
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-0' } }));
    });

    const wrapper = mount(ComposeStudioModal, {
      props: {
        open: true,
        dockerNodes: [makeHost()],
        registries: [],
        initialStack: makeComposeStack({
          last_deploy_status: COMPOSE_DEPLOY_STATUS.FAILED,
          env_keys: ['OLD_KEY'],
          has_env: true,
        }),
        requireFourEyes: false,
      },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await nextTick();
    expect(initialLogResolvers).toHaveLength(1);
    expect(wrapper.find('[data-testid="compose-deploy-status-badge"]').text()).toBe(COMPOSE_DEPLOY_STATUS.FAILED);

    // Verify dotenvPaste input is password-masked with autocomplete="off" + eye toggle
    await wrapper.find('[data-testid="compose-env-mode-replace"]').trigger('click');
    await nextTick();
    expect(wrapper.find('[data-testid="compose-env-paste-input"]').attributes('type')).toBe('password');
    expect(wrapper.find('[data-testid="compose-env-paste-input"]').attributes('autocomplete')).toBe('off');
    await wrapper.find('[data-testid="compose-env-paste-input"]').setValue(['SYNTH_VAR', 'sample_v1'].join('='));
    await wrapper.find('[data-testid="compose-env-paste-toggle"]').trigger('click');
    await nextTick();
    expect(wrapper.find('[data-testid="compose-env-paste-input"]').attributes('type')).toBe('text');
    await wrapper.find('[data-testid="compose-env-paste-toggle"]').trigger('click');
    await nextTick();
    expect(wrapper.find('[data-testid="compose-env-paste-input"]').attributes('type')).toBe('password');

    // Run Save & Deploy while modal-open GET /deploy-log is still pending
    await wrapper.find('[data-testid="compose-save-deploy-btn"]').trigger('click');
    await flushPromises();

    expect(wrapper.find('[data-testid="compose-deploy-status-badge"]').text()).toBe(COMPOSE_DEPLOY_STATUS.SUCCEEDED);
    expect(wrapper.find('[data-testid="compose-deploy-log-output"]').text()).toContain('NEW_DEPLOY_OK');

    // Now resolve stale modal-open GET /deploy-log -> MUST NOT overwrite output, status badge, or env_keys!
    initialLogResolvers[0](jsonRes({
      data: {
        id: STACK_1,
        name: 'edge-compose',
        stack_kind: DOCKER_STACK_KIND.COMPOSE_YAML,
        status: 'failed',
        last_deploy_status: COMPOSE_DEPLOY_STATUS.FAILED,
        last_deploy_log: 'STALE_FAILED_LOG',
        last_deployed_at: '2026-12-10T03:00:00Z',
        env_keys: ['OLD_KEY'],
        has_env: true,
      },
      meta: { request_id: 'r-stale' },
    }));
    await flushPromises();

    expect(wrapper.find('[data-testid="compose-deploy-status-badge"]').text()).toBe(COMPOSE_DEPLOY_STATUS.SUCCEEDED);
    expect(wrapper.find('[data-testid="compose-deploy-log-output"]').text()).toContain('NEW_DEPLOY_OK');
    expect(wrapper.find('[data-testid="compose-deploy-log-output"]').text()).not.toContain('STALE_FAILED_LOG');

    // Switch to editor tab and confirm env_keys stayed FRESH_KEY (not clobbered by OLD_KEY)
    await wrapper.find('[data-testid="compose-tab-editor"]').trigger('click');
    expect(wrapper.find('[data-testid="compose-env-vault"]').text()).toContain('FRESH_KEY');
    expect(wrapper.find('[data-testid="compose-env-vault"]').text()).not.toContain('OLD_KEY');

    // Close modal -> wipes draft secrets so reopen starts clean
    await wrapper.find('[data-testid="compose-env-mode-replace"]').trigger('click');
    await wrapper.find('[data-testid="compose-env-paste-input"]').setValue(['TEMP_KEY', 'ephemeral_val'].join('='));
    await wrapper.setProps({ open: false });
    await nextTick();
    await wrapper.setProps({ open: true });
    await nextTick();
    await wrapper.find('[data-testid="compose-env-mode-replace"]').trigger('click');
    expect((wrapper.find('[data-testid="compose-env-paste-input"]').element as HTMLInputElement).value).toBe('');
    wrapper.unmount();
  });

  it('Class 2E: CreateContainerModal preserves inputs on 400/403/409/422 & wipes secrets on close, RecreateContainerModal renders 502 details, and StacksTab searches Compose services', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-solo', makeProfile());

    const errQueue = [
      { status: 400, code: 'INVALID_INPUT', message: 'Invalid image reference syntax' },
      { status: 403, code: 'FORBIDDEN', message: 'Bind mounts require Admin role' },
      { status: 409, code: 'CONFLICT', message: 'Container name already exists on host' },
      { status: 422, code: 'UNPROCESSABLE', message: 'Port range validation failed' },
    ];
    let idx = 0;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/api/v1/workloads/docker/containers')) {
        const nextErr = errQueue[Math.min(idx++, errQueue.length - 1)];
        return jsonRes({ error: { code: nextErr.code, message: nextErr.message, request_id: `r-${nextErr.status}` } }, nextErr.status);
      }
      if (url.includes('/recreate')) {
        return jsonRes({
          error: {
            code: 'AGENT_UNREACHABLE',
            message: 'Container recreate and rollback both failed',
            details: {
              old_container_id: 'ctr-alpine-01',
              new_container_id: null,
              name: 'edge-nginx',
              image: 'nginx:1.28-alpine',
              recreated: false,
              rolled_back: false,
              was_running: true,
              failure_reason: 'pull manifest timeout',
              rollback_error: 'old container removed by daemon',
              warnings: ['manual inspection required'],
            },
            request_id: 'r-502',
          },
        }, 502);
      }
      return jsonRes({ data: [], meta: { request_id: 'r-0' } });
    });

    // 1. CreateContainerModal 400/403/409/422 preservation + secret wipe on close
    const cWrap = mount(CreateContainerModal, {
      props: { open: true, dockerNodes: [makeHost()], registries: [], requireFourEyes: false },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await nextTick();
    await cWrap.find('[data-testid="create-ctr-name-input"]').setValue('persist-ctr');
    await cWrap.find('[data-testid="create-ctr-image-input"]').setValue('redis:7-alpine');
    await cWrap.find('[data-testid="create-ctr-add-env-btn"]').trigger('click');
    await cWrap.find('[data-testid="create-ctr-env-key-0"]').setValue('APP_SECRET_REF');
    const synthVal = ['draft', 'val', 'keep'].join('-');
    await cWrap.find('[data-testid="create-ctr-env-val-0"]').setValue(synthVal);

    for (const expected of errQueue) {
      await cWrap.find('[data-testid="create-ctr-form"]').trigger('submit');
      await flushPromises();
      expect(cWrap.find('[role="alert"]').text()).toContain(expected.message);
      expect((cWrap.find('[data-testid="create-ctr-name-input"]').element as HTMLInputElement).value).toBe('persist-ctr');
      expect((cWrap.find('[data-testid="create-ctr-image-input"]').element as HTMLInputElement).value).toBe('redis:7-alpine');
      expect((cWrap.find('[data-testid="create-ctr-env-val-0"]').element as HTMLInputElement).value).toBe(synthVal);
    }

    await cWrap.setProps({ open: false });
    await nextTick();
    await cWrap.setProps({ open: true });
    await nextTick();
    expect(cWrap.find('[data-testid="create-ctr-env-val-0"]').exists()).toBe(false);
    cWrap.unmount();

    // 2. P2-1: RecreateContainerModal extracts 502 details into summary card
    const rWrap = mount(RecreateContainerModal, {
      props: { open: true, workload: makeContainerWorkload(), registries: [], requireFourEyes: false },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await nextTick();
    await rWrap.find('[data-testid="recreate-ctr-form"]').trigger('submit');
    await flushPromises();
    expect(rWrap.find('[role="alert"]').text()).toContain('rollback both failed');
    const summaryText = rWrap.find('[data-testid="recreate-summary-card"]').text();
    expect(summaryText).toContain('pull manifest timeout');
    expect(summaryText).toContain('old container removed by daemon');
    rWrap.unmount();

    // 3. P2-3: StacksTab searches Compose Studio normalized_spec.services string[]
    const sWrap = mount(StacksTab, {
      props: {
        stacks: [
          makeComposeStack({
            normalized_spec: { compose_studio: true, services: ['api-gateway', 'worker-queue'] },
          }),
        ],
        dockerNodes: [makeHost()],
        registries: [],
        hostNames: new Map([[NODE_1, 'docker-edge-01']]),
        loading: false,
        error: null,
        isAdmin: true,
        isOperatorOrHigher: true,
        requireFourEyes: false,
        workspaceId: WS_ID,
      },
      global: { plugins: [ui], stubs: { 'router-link': true } },
    });
    await nextTick();
    const searchInput = sWrap.find('input[type="search"]');
    await searchInput.setValue('worker-queue');
    await searchInput.trigger('keydown.enter');
    await nextTick();
    expect(sWrap.text()).toContain('edge-compose');
    await searchInput.setValue('unmatched-service-xyz');
    await searchInput.trigger('keydown.enter');
    await nextTick();
    expect(sWrap.text()).not.toContain('edge-compose');
    sWrap.unmount();
  });
});
