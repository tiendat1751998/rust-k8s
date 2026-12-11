import { beforeEach, describe, expect, it, vi } from 'vitest';
import { nextTick } from 'vue';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory, createRouter } from 'vue-router';
import ui from '@nuxt/ui/vue-plugin';
import CopyButton from '@/components/common/CopyButton.vue';
import ContainerLogsModal from '@/components/workloads/ContainerLogsModal.vue';
import DockerContainerStatsDrawer from '@/components/workloads/DockerContainerStatsDrawer.vue';
import WorkloadsView from '@/views/WorkloadsView.vue';
import type { WorkloadSummary } from '@/api/workloads';
import * as dbOps from '@/api/dbOps';
import {
  ACTION_DOCKER_CONTAINER_BIND_MOUNT,
  buildCreateContainerBindApprovalPayload,
  createDockerContainer,
  type CreateContainerRequest,
} from '@/api/dockerOps';
import { computeCanonicalSha256Hex } from '@/api/approvals';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';

const NODE_ID = '11111111-1111-4111-8111-111111111101';
const WS_ID = '11111111-1111-4111-8111-111111111199';
const RAW_CONTAINER_ID = 'a1b2c3d4e5f60718293a4b5c';

function jsonRes(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function sseRes(events: Array<{ event: string; data: unknown }>): Response {
  const payload = events.map((e) => `event: ${e.event}\ndata: ${JSON.stringify(e.data)}\n\n`).join('');
  const bytes = new TextEncoder().encode(payload);
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(bytes);
      controller.close();
    },
  });
  return new Response(stream, {
    status: 200,
    headers: { 'Content-Type': 'text/event-stream' },
  });
}

function makeDockerWorkload(overrides: Partial<WorkloadSummary> = {}): WorkloadSummary {
  return {
    id: `container:${NODE_ID}:${RAW_CONTAINER_ID}`,
    runtime: 'docker',
    kind: 'Container',
    name: 'api-gateway',
    namespace: null,
    cluster_id: null,
    node_id: NODE_ID,
    node_name: 'node-alpha',
    image: 'nginx:1.27-alpine',
    status: 'running',
    replicas_desired: 1,
    replicas_ready: 1,
    created_at: '2026-12-11T00:00:00Z',
    ...overrides,
  };
}

function assertBareContainerUrl(url: string, suffix: string): void {
  const expectedPath = `/api/v1/workloads/docker/containers/${RAW_CONTAINER_ID}/${suffix}`;
  expect(url).toContain(expectedPath);
  expect(url).toContain(`node_id=${NODE_ID}`);
  expect(url).not.toContain('%3A');
  expect(url).not.toContain(`${NODE_ID}:${RAW_CONTAINER_ID}`);
}

describe('Stage 7 Live QA Defect Regressions (#1 composite container IDs, #2 tablet overflow)', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    const auth = useAuthStore();
    auth.setSession('stage7-test-jwt', {
      id: '11111111-1111-4111-8111-111111111110',
      email: 'ops@example.com',
      display_name: 'Ops Admin',
      role: 'admin',
      workspace_id: WS_ID,
      totp_enabled: false,
      governance_mode: 'solo_devops',
      workspaces: [
        {
          id: WS_ID,
          name: 'Primary',
          slug: 'primary',
          role: 'admin',
          governance_mode: 'solo_devops',
        },
      ],
    });
  });

  it('Defect #1a+1b: DockerContainerStatsDrawer sends bare container ID (never composite nodeId:containerId) to stats, pause, and unpause, and wraps long error text', async () => {
    const calls: string[] = [];
    let paused = false;
    let failStats = false;

    globalThis.fetch = vi.fn().mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      calls.push(url);
      if (url.includes('/stats')) {
        if (failStats) {
          return Promise.resolve(
            jsonRes(
              {
                error: {
                  code: 'NOT_FOUND',
                  message: `Container ${RAW_CONTAINER_ID}${RAW_CONTAINER_ID} not found on host ${NODE_ID}`,
                },
              },
              404,
            ),
          );
        }
        return Promise.resolve(
          jsonRes({
            data: {
              container_id: RAW_CONTAINER_ID,
              name: 'api-gateway',
              image: 'nginx:1.27-alpine',
              state: paused ? 'paused' : 'running',
              cpu_pct: 12.5,
              mem_usage_bytes: 64 * 1024 * 1024,
              mem_limit_bytes: 256 * 1024 * 1024,
              net_rx_bytes: 1024,
              net_tx_bytes: 2048,
              block_read_bytes: 512,
              block_write_bytes: 512,
              pids: 9,
            },
          }),
        );
      }
      if (url.includes('/pause')) {
        paused = true;
        return Promise.resolve(jsonRes({ data: { container_id: RAW_CONTAINER_ID, status: 'paused' } }));
      }
      if (url.includes('/unpause')) {
        paused = false;
        return Promise.resolve(jsonRes({ data: { container_id: RAW_CONTAINER_ID, status: 'running' } }));
      }
      return Promise.resolve(jsonRes({ data: {} }));
    }) as unknown as typeof fetch;

    const wrapper = mount(DockerContainerStatsDrawer, {
      props: { open: true, workload: makeDockerWorkload(), canOperate: true },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await flushPromises();

    const statsUrl = calls.find((u) => u.includes('/stats'));
    expect(statsUrl).toBeDefined();
    assertBareContainerUrl(statsUrl!, 'stats');

    await wrapper.find('[data-testid="container-stats-pause-btn"]').trigger('click');
    await flushPromises();
    const pauseUrl = calls.find((u) => u.includes('/pause'));
    expect(pauseUrl).toBeDefined();
    assertBareContainerUrl(pauseUrl!, 'pause');

    await wrapper.find('[data-testid="container-stats-unpause-btn"]').trigger('click');
    await flushPromises();
    const unpauseUrl = calls.find((u) => u.includes('/unpause'));
    expect(unpauseUrl).toBeDefined();
    assertBareContainerUrl(unpauseUrl!, 'unpause');

    failStats = true;
    await wrapper.find('[data-testid="container-stats-refresh-btn"]').trigger('click');
    await flushPromises();
    const errorEl = wrapper.find('[data-testid="container-stats-error"]');
    expect(errorEl.exists()).toBe(true);
    expect(errorEl.find('.stats-error-copy').exists()).toBe(true);
    wrapper.unmount();
  });

  it('Defect #1c: ContainerLogsModal live stream sends bare container ID with node_id query param (zero %3A composite prefix)', async () => {
    const calls: string[] = [];
    globalThis.fetch = vi.fn().mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      calls.push(url);
      if (url.includes('/logs/stream')) {
        return Promise.resolve(
          sseRes([
            { event: 'log', data: { seq: 1, fd: 'stdout', data: 'boot ok\n' } },
            { event: 'done', data: { seq: 2, exit_code: 0 } },
          ]),
        );
      }
      return Promise.resolve(jsonRes({ data: { lines: ['snapshot line'], truncated: false } }));
    }) as unknown as typeof fetch;

    const wrapper = mount(ContainerLogsModal, {
      props: { open: true, workload: makeDockerWorkload(), initialLive: true },
      global: { plugins: [ui], stubs: { teleport: true } },
    });
    await flushPromises();

    const streamUrl = calls.find((u) => u.includes('/logs/stream'));
    expect(streamUrl).toBeDefined();
    assertBareContainerUrl(streamUrl!, 'logs/stream');
    wrapper.unmount();
  });

  it('Defect #1d: WorkloadsView Pause/Unpause sends bare container ID alongside node_id query param', async () => {
    const calls: string[] = [];
    globalThis.fetch = vi.fn().mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      calls.push(url);
      if (url.includes('/pause') || url.includes('/unpause')) {
        return Promise.resolve(
          jsonRes({ data: { container_id: RAW_CONTAINER_ID, status: url.includes('/unpause') ? 'running' : 'paused' } }),
        );
      }
      if (url.includes('/api/v1/workloads/docker/stacks')) {
        return Promise.resolve(jsonRes({ data: [] }));
      }
      if (url.includes('/api/v1/workloads/registries')) {
        return Promise.resolve(jsonRes({ data: [] }));
      }
      if (url.includes('/api/v1/hosts/clusters')) {
        return Promise.resolve(jsonRes({ data: [] }));
      }
      if (url.includes('/api/v1/hosts')) {
        return Promise.resolve(
          jsonRes({
            data: [
              {
                id: NODE_ID,
                hostname: 'node-alpha',
                status: 'online',
                tunnel_connected: true,
                docker_available: true,
              },
            ],
          }),
        );
      }
      if (url.includes('/api/v1/workloads')) {
        return Promise.resolve(
          jsonRes({
            data: {
              k8s_configured: false,
              items: [makeDockerWorkload()],
            },
          }),
        );
      }
      return Promise.resolve(jsonRes({ data: [] }));
    }) as unknown as typeof fetch;

    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/workloads', component: WorkloadsView },
        { path: '/logs', component: { template: '<div />' } },
      ],
    });
    await router.push('/workloads?tab=containers');
    await router.isReady();

    const wrapper = mount(WorkloadsView, {
      global: {
        plugins: [router, ui],
      },
      attachTo: document.body,
    });
    await flushPromises();

    const triggerEl = wrapper.find(
      `[data-testid="wl-actions-menu-container:${NODE_ID}:${RAW_CONTAINER_ID}"]`,
    ).element;
    triggerEl.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await flushPromises();
    await nextTick();
    const pauseItem = Array.from(document.body.querySelectorAll<HTMLElement>('[role="menuitem"]')).find(
      (el) => el.textContent?.trim() === 'Pause',
    );
    expect(pauseItem).toBeDefined();
    pauseItem!.click();
    await flushPromises();

    const pauseUrl = calls.find((u) => u.includes('/pause'));
    expect(pauseUrl).toBeDefined();
    assertBareContainerUrl(pauseUrl!, 'pause');

    triggerEl.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await flushPromises();
    await nextTick();
    const unpauseItem = Array.from(
      document.body.querySelectorAll<HTMLElement>('[role="menuitem"]'),
    ).find((el) => el.textContent?.trim() === 'Unpause');
    expect(unpauseItem).toBeDefined();
    unpauseItem!.click();
    await flushPromises();

    const unpauseUrl = calls.find((u) => u.includes('/unpause'));
    expect(unpauseUrl).toBeDefined();
    assertBareContainerUrl(unpauseUrl!, 'unpause');
    wrapper.unmount();
  });

  it('Defect #2: CopyButton anchors sr-only live region inside a relative button with top-0 left-0 to prevent tablet horizontal overflow', () => {
    const wrapper = mount(CopyButton, {
      props: { value: 'nginx:1.27-alpine', size: 'xs' },
    });
    const btn = wrapper.find('button');
    expect(btn.exists()).toBe(true);
    expect(btn.classes()).toContain('relative');

    const srSpan = wrapper.find('span.sr-only');
    expect(srSpan.exists()).toBe(true);
    expect(srSpan.classes()).toContain('top-0');
    expect(srSpan.classes()).toContain('left-0');
    wrapper.unmount();
  });
});

describe('Stage 7 Part 2 Security Contract Parity (dbOps target_sha256 + dockerOps allow_privileged_ports)', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    const auth = useAuthStore();
    auth.setSession('stage7-part2-jwt', {
      id: '11111111-1111-4111-8111-111111111110',
      email: 'ops@example.com',
      display_name: 'Ops Admin',
      role: 'admin',
      workspace_id: WS_ID,
      totp_enabled: false,
      governance_mode: 'solo_devops',
      workspaces: [
        { id: WS_ID, name: 'Primary', slug: 'primary', role: 'admin', governance_mode: 'solo_devops' },
      ],
    });
  });

  it('computeDbTargetSha256 preserves "" vs null, trims non-null strings, and detects target substitution', async () => {
    const baseHash = await dbOps.computeDbTargetSha256({
      node_id: NODE_ID,
      access_mode: dbOps.DB_ACCESS_MODE.HOST_TCP,
      container_name: null,
      database: ' app_prod ',
      host: ' 127.0.0.1 ',
      port: 5432,
      redis_db: null,
    });
    const expectedCanonical = await computeCanonicalSha256Hex({
      access_mode: 'host_tcp',
      container_name: null,
      database: 'app_prod',
      host: '127.0.0.1',
      node_id: NODE_ID,
      port: 5432,
      redis_db: null,
    });
    expect(baseHash).toBe(expectedCanonical);
    expect(baseHash).toMatch(/^[0-9a-f]{64}$/);

    // Empty string "" MUST remain "" (not coerced to null) to match Rust Option<String>.as_deref().map(str::trim)
    const emptyStrHash = await dbOps.computeDbTargetSha256({
      node_id: NODE_ID,
      access_mode: dbOps.DB_ACCESS_MODE.HOST_TCP,
      container_name: '',
      database: 'app_prod',
      host: '127.0.0.1',
      port: 5432,
      redis_db: null,
    });
    expect(emptyStrHash).not.toBe(baseHash);

    // Target substitution (different host/port/database) MUST change digest
    const swappedHost = await dbOps.computeDbTargetSha256({
      node_id: NODE_ID,
      access_mode: dbOps.DB_ACCESS_MODE.HOST_TCP,
      container_name: null,
      database: 'app_prod',
      host: '10.0.0.5',
      port: 5432,
      redis_db: null,
    });
    expect(swappedHost).not.toBe(baseHash);
  });

  it('buildHostDbRestoreCommitApprovalPayload widens timeout_secs to nullable/optional', () => {
    const payload = dbOps.buildHostDbRestoreCommitApprovalPayload({
      node_id: NODE_ID,
      restore_id: '22222222-2222-4222-8222-222222222201',
      target_sha256: 'a'.repeat(64),
      expected_sha256: 'b'.repeat(64),
    });
    expect(payload.timeout_secs).toBeNull();
  });

  it('CreateContainerRequest forwards allow_privileged_ports, emits it conditionally in approval payload, and triggers step-up on privileged ports', async () => {
    const reqWithPriv: CreateContainerRequest = {
      node_id: NODE_ID,
      name: 'edge-proxy',
      image: 'nginx:1.27-alpine',
      ports: [{ host_port: 80, container_port: 80 }],
      allow_privileged_ports: true,
    };

    const approvalPriv = buildCreateContainerBindApprovalPayload(reqWithPriv);
    expect(approvalPriv.allow_privileged_ports).toBe(true);

    const approvalUnpriv = buildCreateContainerBindApprovalPayload({
      node_id: NODE_ID,
      name: 'app-web',
      image: 'nginx:1.27-alpine',
      ports: [{ host_port: 8080, container_port: 80 }],
    });
    expect('allow_privileged_ports' in approvalUnpriv).toBe(false);

    const sentBodies: Record<string, unknown>[] = [];
    const appStore = useAppStore();
    const stepUpSpy = vi.spyOn(appStore, 'requestStepUp').mockResolvedValue('totp-priv-port-token');

    let firstCall = true;
    globalThis.fetch = vi.fn().mockImplementation((_url: string, init?: RequestInit) => {
      sentBodies.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
      if (firstCall) {
        firstCall = false;
        return Promise.resolve(
          jsonRes(
            {
              error: {
                code: 'STEP_UP_REQUIRED',
                message: 'Step-up required for privileged ports',
              },
            },
            403,
          ),
        );
      }
      return Promise.resolve(
        jsonRes({
          data: {
            id: RAW_CONTAINER_ID,
            name: 'edge-proxy',
            image: 'nginx:1.27-alpine',
            started: true,
            state: 'running',
            warnings: [],
          },
        }),
      );
    }) as unknown as typeof fetch;

    await createDockerContainer(reqWithPriv);
    expect(sentBodies[0].allow_privileged_ports).toBe(true);
    expect(stepUpSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        action: ACTION_DOCKER_CONTAINER_BIND_MOUNT,
        targetId: `${NODE_ID}:edge-proxy`,
      }),
    );
  });
});
