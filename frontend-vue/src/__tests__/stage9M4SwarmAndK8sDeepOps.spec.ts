import { nextTick } from 'vue';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ui from '@nuxt/ui/vue-plugin';
import {
  ACTION_SWARM_NODE_AVAILABILITY,
  K8S_SECRET_CREATE_ENCODING,
  SWARM_NODE_AVAILABILITY,
  buildK8sSecretCreateApprovalPayload,
  buildSwarmNodeAvailabilityApprovalPayload,
  canonicalJsonStringify,
} from '@/api/approvals';
import { CAPABILITY, GRANT_EFFECT, RESOURCE_KIND, type EffectivePermissionsDto } from '@/api/iam';
import {
  ACTION_K8S_SECRET_MUTATE,
  CREATE_K8S_SECRET_TYPE,
  K8S_EXPLORER_DETAIL_KIND,
  K8S_MULTIPOD_LOG_KIND,
  K8S_OPS_EXPLORER_KIND,
  MAX_MULTIPOD_LOG_BUFFER_LINES,
  STEP_UP_K8S_SECRET_MUTATE,
  createK8sSecret,
  getK8sExplorerDetail,
  streamK8sWorkloadLogs,
  type K8sExplorerDetailResponse,
  type MultiplexLogLineEvent,
  type MultiplexPodsHeaderEvent,
} from '@/api/k8sOps';
import {
  listSwarmNodes,
  listSwarmTasks,
  setSwarmNodeAvailability,
  updateSwarmService,
  type SwarmNodeSummary,
  type SwarmTaskSummary,
} from '@/api/swarmOps';
import { WORKLOAD_KIND, WORKLOAD_RUNTIME, type K8sExplorerItemDto, type WorkloadSummary } from '@/api/workloads';
import K8sCreateSecretDrawer from '@/components/workloads/K8sCreateSecretDrawer.vue';
import K8sExtendedResourceInspectorDrawer from '@/components/workloads/K8sExtendedResourceInspectorDrawer.vue';
import K8sMultiPodLogsDrawer from '@/components/workloads/K8sMultiPodLogsDrawer.vue';
import K8sResourceExplorerPanel from '@/components/workloads/K8sResourceExplorerPanel.vue';
import SwarmNodesDrawer from '@/components/workloads/SwarmNodesDrawer.vue';
import SwarmServiceDetailDrawer from '@/components/workloads/SwarmServiceDetailDrawer.vue';
import WorkloadsResourceTable from '@/components/workloads/WorkloadsResourceTable.vue';
import WorkloadsView from '@/views/WorkloadsView.vue';
import { createAppRouter } from '@/router';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore, type WorkspaceRole } from '@/stores/authStore';

const WS_ID = '11111111-aaaa-4bbb-8ccc-000000000001';
const NODE_MGR = '22222222-aaaa-4bbb-8ccc-000000000010';
const CLUSTER_ID = '33333333-aaaa-4bbb-8ccc-000000000010';
const ADMIN_ID = '55555555-aaaa-4bbb-8ccc-000000000001';
const OP_ID = '55555555-aaaa-4bbb-8ccc-000000000002';
const APR_V14 = '99999999-aaaa-4bbb-8ccc-000000000014';
const APR_V16 = '99999999-aaaa-4bbb-8ccc-000000000016';
const MAINT_WIN_ID = '88888888-aaaa-4bbb-8ccc-000000000099';
const TEST_TOKEN = ['tok', 'stage9', 'm4', 'ops'].join('-');
const TEST_STEP_UP = ['stepup', 'stage9', 'm4', '01'].join('-');

function jsonRes(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function sseRes(chunks: string[]): Response {
  const encoder = new TextEncoder();
  let idx = 0;
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (idx < chunks.length) {
        controller.enqueue(encoder.encode(chunks[idx++]));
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

function seedSession(opts: {
  id?: string;
  role: WorkspaceRole;
  governanceMode?: 'solo_devops' | 'team_four_eyes';
  permissions?: EffectivePermissionsDto | null;
}): void {
  const auth = useAuthStore();
  const mode = opts.governanceMode ?? 'team_four_eyes';
  auth.setSession(TEST_TOKEN, {
    id: opts.id ?? ADMIN_ID,
    email: `${opts.role}@example.com`,
    display_name: opts.role.toUpperCase(),
    role: opts.role,
    workspace_id: WS_ID,
    totp_enabled: true,
    is_superadmin: false,
    governance_mode: mode,
    workspaces: [{ id: WS_ID, name: 'Primary', role: opts.role, governance_mode: mode }],
  });
  auth.setPermissions(opts.permissions ?? null);
}

function sampleSwarmNodes(): SwarmNodeSummary[] {
  return [
    {
      id: 'sw-node-mgr-1',
      hostname: 'swarm-mgr-01',
      role: 'manager',
      availability: 'active',
      state: 'ready',
      addr: '10.20.0.10',
      engine_version: '27.3.1',
      is_leader: true,
    },
    {
      id: 'sw-node-wrk-2',
      hostname: 'swarm-wrk-02',
      role: 'worker',
      availability: 'active',
      state: 'ready',
      addr: '10.20.0.11',
      engine_version: '27.3.1',
      is_leader: false,
    },
  ];
}

function sampleSwarmTasks(): SwarmTaskSummary[] {
  return [
    {
      id: 'task-001',
      service_id: 'svc-web-api',
      node_id: 'sw-node-wrk-2',
      node_hostname: 'swarm-wrk-02',
      slot: 1,
      desired_state: 'running',
      current_state: 'running',
      message: 'started',
      error: null,
      container_id: 'abc123def456',
      image: 'nginx:1.27-alpine',
      updated_at: '2026-12-13T12:00:00Z',
    },
    {
      id: 'task-002',
      service_id: 'svc-web-api',
      node_id: 'sw-node-mgr-1',
      node_hostname: 'swarm-mgr-01',
      slot: 2,
      desired_state: 'shutdown',
      current_state: 'failed',
      message: 'task: non-zero exit (137)',
      error: 'OOMKilled token=[REDACTED]',
      container_id: 'def456abc123',
      image: 'nginx:1.26-alpine',
      updated_at: '2026-12-13T11:55:00Z',
    },
  ];
}

function sampleSwarmWorkload(): WorkloadSummary {
  return {
    id: `service:${NODE_MGR}:svc-web-api`,
    runtime: WORKLOAD_RUNTIME.SWARM,
    kind: WORKLOAD_KIND.SERVICE,
    name: 'web-api',
    namespace: null,
    cluster_id: null,
    node_id: NODE_MGR,
    node_name: 'swarm-mgr-01',
    image: 'nginx:1.27-alpine',
    status: 'running',
    replicas_desired: 2,
    replicas_ready: 2,
    created_at: '2026-12-13T10:00:00Z',
  };
}

function makeDetailResponse(detailKind: (typeof K8S_EXPLORER_DETAIL_KIND)[keyof typeof K8S_EXPLORER_DETAIL_KIND]): K8sExplorerDetailResponse {
  const baseItem: K8sExplorerItemDto = {
    cluster_id: CLUSTER_ID,
    kind: detailKind,
    namespace: 'prod',
    name: `demo-${detailKind}`,
    status: 'Ready',
    summary: 'active',
    created_at: '2026-12-13T10:00:00Z',
    unschedulable: null,
    containers: ['app'],
    node_name: null,
    reason: null,
    message: null,
    event_type: null,
    count: null,
    involved_object: null,
  };
  if (detailKind === K8S_EXPLORER_DETAIL_KIND.JOB) {
    return {
      cluster_id: CLUSTER_ID,
      item: baseItem,
      resource_version: '41',
      uid: 'uid-job-1',
      labels: { app: 'migrate' },
      annotations_count: 2,
      details: {
        detail_kind: K8S_EXPLORER_DETAIL_KIND.JOB,
        completions: 2,
        parallelism: 1,
        backoff_limit: 4,
        active_deadline_seconds: 600,
        ttl_seconds_after_finished: 300,
        completion_mode: 'NonIndexed',
        suspend: false,
        active: 0,
        succeeded: 2,
        failed: 0,
        start_time: '2026-12-13T10:00:00Z',
        completion_time: '2026-12-13T10:02:00Z',
        conditions: [{ condition_type: 'Complete', status: 'True', reason: 'Done', message: null, last_transition_time: null }],
        containers: [{ name: 'migrate', image: 'app:1.2' }],
      },
    };
  }
  if (detailKind === K8S_EXPLORER_DETAIL_KIND.STATEFUL_SET) {
    return {
      cluster_id: CLUSTER_ID,
      item: baseItem,
      resource_version: '42',
      uid: 'uid-sts-1',
      labels: { tier: 'db' },
      annotations_count: 1,
      details: {
        detail_kind: K8S_EXPLORER_DETAIL_KIND.STATEFUL_SET,
        service_name: 'pg-headless',
        pod_management_policy: 'OrderedReady',
        update_strategy: 'RollingUpdate',
        replicas: 3,
        ready_replicas: 3,
        current_replicas: 3,
        updated_replicas: 3,
        available_replicas: 3,
        current_revision: 'pg-rev-1',
        update_revision: 'pg-rev-2',
        volume_claim_templates: [{ name: 'pgdata', storage_class_name: 'gp3', access_modes: ['ReadWriteOnce'], storage_request: '50Gi' }],
        containers: [{ name: 'postgres', image: 'postgres:16' }],
      },
    };
  }
  if (detailKind === K8S_EXPLORER_DETAIL_KIND.DAEMON_SET) {
    return {
      cluster_id: CLUSTER_ID,
      item: baseItem,
      resource_version: '43',
      uid: 'uid-ds-1',
      labels: { role: 'agent' },
      annotations_count: 0,
      details: {
        detail_kind: K8S_EXPLORER_DETAIL_KIND.DAEMON_SET,
        update_strategy: 'RollingUpdate',
        desired_number_scheduled: 4,
        current_number_scheduled: 4,
        number_ready: 4,
        updated_number_scheduled: 4,
        number_available: 4,
        number_misscheduled: 0,
        node_selector: { 'kubernetes.io/os': 'linux' },
        tolerations_count: 2,
        containers: [{ name: 'node-exporter', image: 'prom/node-exporter:v1.8' }],
      },
    };
  }
  if (detailKind === K8S_EXPLORER_DETAIL_KIND.INGRESS) {
    return {
      cluster_id: CLUSTER_ID,
      item: baseItem,
      resource_version: '44',
      uid: 'uid-ing-1',
      labels: {},
      annotations_count: 3,
      details: {
        detail_kind: K8S_EXPLORER_DETAIL_KIND.INGRESS,
        ingress_class_name: 'nginx',
        rules: [{ host: 'api.example.com', paths: [{ path: '/v1', path_type: 'Prefix', backend: { service_name: 'api-svc', service_port: '8080' } }] }],
        tls: [{ hosts: ['api.example.com'], secret_name: 'edge-tls' }],
        load_balancer_addresses: [{ hostname: 'lb.example.com', ip: null }],
        default_backend: null,
      },
    };
  }
  return {
    cluster_id: CLUSTER_ID,
    item: baseItem,
    resource_version: '45',
    uid: 'uid-pvc-1',
    labels: {},
    annotations_count: 1,
    details: {
      detail_kind: K8S_EXPLORER_DETAIL_KIND.PVC,
      phase: 'Bound',
      volume_name: 'pvc-vol-99',
      storage_class_name: 'gp3-encrypted',
      volume_mode: 'Filesystem',
      access_modes: ['ReadWriteOnce'],
      requested_storage: '50Gi',
      capacity_storage: '50Gi',
      conditions: [],
    },
  };
}

describe('Stage 9 M9.4 — Swarm Workbench, K8s Create Secret, Multi-Pod SSE Logs & 5-Kind Explorer', () => {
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

  it('Class 1A: swarmOps.ts & k8sOps.ts API contracts match backend routes, v14/v16 headers, and SSE multiplexing', async () => {
    seedSession({ role: 'admin' });
    const calls: { url: string; method: string; headers: Headers; body: string | null }[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const body = typeof init?.body === 'string' ? init.body : null;
      calls.push({ url, method, headers: new Headers(init?.headers), body });

      if (url.includes('/workloads/swarm/nodes') && method === 'GET') {
        return jsonRes({ data: { docker_available: true, swarm_active: true, items: sampleSwarmNodes() }, meta: { request_id: 'r1' } });
      }
      if (url.includes('/workloads/swarm/services/svc-web-api/tasks')) {
        return jsonRes({ data: { node_id: NODE_MGR, service_id: 'svc-web-api', tasks: sampleSwarmTasks() }, meta: { request_id: 'r2' } });
      }
      if (url.includes('/workloads/swarm/services/svc-web-api/update')) {
        return jsonRes({ data: { node_id: NODE_MGR, service_id: 'svc-web-api', warnings: ['image digest pinned'] }, meta: { request_id: 'r3' } });
      }
      if (url.includes('/availability')) {
        return jsonRes({
          data: {
            node_id: NODE_MGR,
            target_node: 'sw-node-wrk-2',
            availability: SWARM_NODE_AVAILABILITY.DRAIN,
            maintenance_window_id: MAINT_WIN_ID,
            cancelled_auto_windows: 0,
          },
          meta: { request_id: 'r4' },
        });
      }
      if (url.includes('/workloads/k8s/secrets') && method === 'POST') {
        return jsonRes(
          {
            data: {
              created: true,
              cluster_id: CLUSTER_ID,
              name: 'app-env',
              namespace: 'prod',
              secret_type: 'Opaque',
              keys: ['API_KEY'],
              keys_count: 1,
              resource_version: '77',
              immutable: false,
            },
            meta: { request_id: 'r5' },
          },
          201,
        );
      }
      if (url.includes('/workloads/k8s/explorer/job/prod/nightly')) {
        return jsonRes({ data: makeDetailResponse(K8S_EXPLORER_DETAIL_KIND.JOB), meta: { request_id: 'r6' } });
      }
      if (url.includes('/workloads/k8s/workloads/deployment/prod/api/logs')) {
        return sseRes([
          `event: pods\ndata: ${JSON.stringify({ matched_pods: 2, streaming_pods: 2, truncated: false, pods: [{ name: 'api-1', phase: 'Running', container: 'app', ready: true }] })}\n\n`,
          `event: log\ndata: ${JSON.stringify({ pod: 'api-1', container: 'app', ts: '2026-12-13T12:00:00Z', line: 'server ready' })}\n\n`,
        ]);
      }
      return jsonRes({ data: {}, meta: { request_id: 'r-def' } });
    });

    await listSwarmNodes(NODE_MGR);
    await listSwarmTasks('svc-web-api', NODE_MGR);
    await updateSwarmService('svc-web-api', { node_id: NODE_MGR, image: 'nginx:1.27.3', replicas: 3 });
    const availRes = await setSwarmNodeAvailability(
      'sw-node-wrk-2',
      { node_id: NODE_MGR, availability: SWARM_NODE_AVAILABILITY.DRAIN },
      { stepUpToken: TEST_STEP_UP, approvalRequestId: APR_V14 },
    );
    expect(availRes.data.maintenance_window_id).toBe(MAINT_WIN_ID);

    const syntheticVal = ['sec', 'm4', 'opaque', '991'].join('_');
    const created = await createK8sSecret(
      {
        cluster_id: CLUSTER_ID,
        namespace: 'prod',
        name: 'app-env',
        secret_type: CREATE_K8S_SECRET_TYPE.OPAQUE,
        entries: [{ key: 'API_KEY', encoding: K8S_SECRET_CREATE_ENCODING.UTF8, value: syntheticVal }],
      },
      TEST_STEP_UP,
      { approvalRequestId: APR_V16 },
    );
    expect(created.data.created).toBe(true);

    const jobDetail = await getK8sExplorerDetail(K8S_OPS_EXPLORER_KIND.JOB, 'prod', 'nightly', CLUSTER_ID);
    expect(jobDetail.data.details?.detail_kind).toBe(K8S_EXPLORER_DETAIL_KIND.JOB);

    const headersSeen: MultiplexPodsHeaderEvent[] = [];
    const linesSeen: MultiplexLogLineEvent[] = [];
    const ctrl = new AbortController();
    await streamK8sWorkloadLogs(
      { kind: K8S_MULTIPOD_LOG_KIND.DEPLOYMENT, namespace: 'prod', name: 'api', clusterId: CLUSTER_ID, tailLines: 100 },
      {
        onPodsHeader: (h) => { headersSeen.push(h); },
        onLogLine: (l) => { linesSeen.push(l); },
      },
      ctrl.signal,
    );
    expect(headersSeen[0]?.matched_pods).toBe(2);
    expect(linesSeen).toHaveLength(1);
    expect(linesSeen[0].pod).toBe('api-1');
    expect(linesSeen[0].line).toBe('server ready');

    // Verify Step-Up + 4-Eyes headers on Drain and Secret Create
    const drainCall = calls.find((c) => c.url.includes('/availability'));
    expect(drainCall?.headers.get('X-Step-Up-Token')).toBe(TEST_STEP_UP);
    expect(drainCall?.headers.get('X-Approval-Request-Id')).toBe(APR_V14);
    const secCall = calls.find((c) => c.url.includes('/workloads/k8s/secrets') && c.method === 'POST');
    expect(secCall?.headers.get('X-Step-Up-Token')).toBe(TEST_STEP_UP);
    expect(secCall?.headers.get('X-Approval-Request-Id')).toBe(APR_V16);
  });

  it('Class 1B: SwarmNodesDrawer (v14 Drain + auto_drain indicator), SwarmServiceDetailDrawer (Tasks, SSE Logs, Update/Rollback), and WorkloadsResourceTable Swarm menu', async () => {
    seedSession({ role: 'admin', governanceMode: 'team_four_eyes' });
    const app = useAppStore();
    vi.spyOn(app, 'requestStepUp').mockResolvedValue(TEST_STEP_UP);

    const updateBodies: Record<string, unknown>[] = [];
    const availBodies: Record<string, unknown>[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.includes('/workloads/swarm/nodes') && method === 'GET') {
        return jsonRes({ data: { docker_available: true, swarm_active: true, items: sampleSwarmNodes() }, meta: { request_id: 'r-sn' } });
      }
      if (url.includes('/availability') && method === 'POST') {
        availBodies.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
        return jsonRes({
          data: {
            node_id: NODE_MGR,
            target_node: 'sw-node-wrk-2',
            availability: SWARM_NODE_AVAILABILITY.DRAIN,
            maintenance_window_id: MAINT_WIN_ID,
            cancelled_auto_windows: 0,
          },
          meta: { request_id: 'r-av' },
        });
      }
      if (url.includes('/workloads/swarm/services/svc-web-api/tasks')) {
        return jsonRes({ data: { node_id: NODE_MGR, service_id: 'svc-web-api', tasks: sampleSwarmTasks() }, meta: { request_id: 'r-tk' } });
      }
      if (url.includes('/workloads/swarm/services/svc-web-api/logs/stream')) {
        return sseRes([
          `event: log\ndata: ${JSON.stringify({ seq: 1, fd: 'stdout', data: 'swarm worker listening on :8080\n' })}\n\n`,
          `event: done\ndata: ${JSON.stringify({ seq: 2, exit_code: 0 })}\n\n`,
        ]);
      }
      if (url.includes('/workloads/swarm/services/svc-web-api/update')) {
        updateBodies.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
        return jsonRes({ data: { node_id: NODE_MGR, service_id: 'svc-web-api', warnings: [] }, meta: { request_id: 'r-up' } });
      }
      if (url.includes('/api/v1/approvals')) return jsonRes({ data: [], meta: { request_id: 'r-ap' } });
      return jsonRes({ data: {}, meta: { request_id: 'r-def' } });
    });

    // 1. SwarmNodesDrawer -> Drain triggers v14 4-Eyes + Step-Up + shows auto_drain silence badge
    const nodesWrap = mount(SwarmNodesDrawer, {
      props: {
        open: true,
        managerNodeId: NODE_MGR,
        dockerNodes: [{ id: NODE_MGR, hostname: 'swarm-mgr-01', runtime_kind: 'docker_swarm' }],
        requireFourEyes: true,
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    expect(document.body.textContent).toContain('swarm-wrk-02');
    document.body.querySelector<HTMLButtonElement>('[data-testid="swarm-node-drain-sw-node-wrk-2"]')?.click();
    await nextTick();
    const expectedV14 = canonicalJsonStringify(
      buildSwarmNodeAvailabilityApprovalPayload({
        node_id: NODE_MGR,
        target_node: 'sw-node-wrk-2',
        availability: SWARM_NODE_AVAILABILITY.DRAIN,
      }),
    );
    expect(document.body.querySelector('[data-testid="four-eyes-approval-bar"]')?.textContent).toContain(expectedV14);
    const aprInput = document.body.querySelector<HTMLInputElement>('[data-testid="swarm-avail-approval-input"]')!;
    aprInput.value = APR_V14;
    aprInput.dispatchEvent(new Event('input'));
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="swarm-avail-confirm-btn"]')?.click();
    await flushPromises();
    await nextTick();
    expect(availBodies).toHaveLength(1);
    expect(availBodies[0].availability).toBe('drain');
    expect(app.requestStepUp).toHaveBeenCalledWith(
      expect.objectContaining({
        action: ACTION_SWARM_NODE_AVAILABILITY,
        targetId: `${NODE_MGR}:sw-node-wrk-2`,
      }),
    );
    expect(document.body.querySelector('[data-testid="swarm-auto-drain-indicator"]')?.textContent).toContain('Auto-Drain');
    nodesWrap.unmount();

    // 2. SwarmServiceDetailDrawer -> Tasks, Live Logs, Update & Rollback
    const svcWrap = mount(SwarmServiceDetailDrawer, {
      props: { open: true, workload: sampleSwarmWorkload(), registries: [], initialTab: 'tasks' },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    expect(document.body.textContent).toContain('swarm-wrk-02');
    expect(document.body.textContent).toContain('OOMKilled');

    // Switch to Live Logs tab -> starts SSE stream into LiveStreamTerminal
    document.body.querySelector<HTMLButtonElement>('[data-testid="swarm-svc-tab-logs"]')?.click();
    await flushPromises();
    await nextTick();
    expect(document.body.textContent).toContain('swarm worker listening on :8080');

    // Switch to Update tab -> Rollback sends standalone { rollback: true }
    document.body.querySelector<HTMLButtonElement>('[data-testid="swarm-svc-tab-update"]')?.click();
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="swarm-svc-rollback-btn"]')?.click();
    await flushPromises();
    expect(updateBodies).toHaveLength(1);
    expect(updateBodies[0]).toEqual({ node_id: NODE_MGR, rollback: true });
    svcWrap.unmount();

    // 3. WorkloadsResourceTable enables Swarm quick buttons (Tasks, Logs) & action menu (Restart, Rollback)
    const tableRouter = createAppRouter(createMemoryHistory());
    await tableRouter.push('/workloads');
    await tableRouter.isReady();
    const tableWrap = mount(WorkloadsResourceTable, {
      props: {
        activeTab: 'containers',
        deployments: [],
        containers: [sampleSwarmWorkload()],
        explorerItems: [],
        availableNamespaces: [],
        selectedNamespace: 'all',
        selectedClusterId: 'all',
        k8sConfigured: false,
        loading: false,
        errorMessage: null,
        isAdmin: true,
        isOperatorOrHigher: true,
        requireFourEyes: false,
        workspaceId: WS_ID,
        dockerBusyId: null,
        openingExecId: null,
      },
      global: { plugins: [tableRouter, ui] },
    });
    expect(tableWrap.find('[data-testid="swarm-tasks-btn-svc-web-api"]').exists()).toBe(true);
    expect(tableWrap.find('[data-testid="swarm-logs-btn-svc-web-api"]').exists()).toBe(true);
    await tableWrap.find('[data-testid="swarm-tasks-btn-svc-web-api"]').trigger('click');
    expect(tableWrap.emitted('open-swarm-detail')?.[0]?.[1]).toBe('tasks');
    tableWrap.unmount();
  });

  it('Class 1C: K8sCreateSecretDrawer (v16 zero-plaintext 4-Eyes + memory wipe on close), K8sMultiPodLogsDrawer, and K8sExtendedResourceInspectorDrawer (all 5 kinds)', async () => {
    seedSession({ role: 'admin', governanceMode: 'team_four_eyes' });
    const app = useAppStore();
    vi.spyOn(app, 'requestStepUp').mockResolvedValue(TEST_STEP_UP);

    const syntheticSecretVal = ['s9', 'secret', 'val', 'zeroize', '77'].join('-');
    const createdBodies: Record<string, unknown>[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.includes('/workloads/k8s/secrets') && method === 'POST') {
        createdBodies.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
        return jsonRes(
          {
            data: {
              created: true,
              cluster_id: CLUSTER_ID,
              name: 'api-secret',
              namespace: 'prod',
              secret_type: 'Opaque',
              keys: ['DB_PASS'],
              keys_count: 1,
              resource_version: '88',
              immutable: false,
            },
            meta: { request_id: 'r-cs' },
          },
          201,
        );
      }
      if (url.includes('/workloads/k8s/explorer/')) {
        if (url.includes('/job/')) return jsonRes({ data: makeDetailResponse(K8S_EXPLORER_DETAIL_KIND.JOB), meta: { request_id: 'r-j' } });
        if (url.includes('/stateful_set/')) return jsonRes({ data: makeDetailResponse(K8S_EXPLORER_DETAIL_KIND.STATEFUL_SET), meta: { request_id: 'r-s' } });
        if (url.includes('/daemon_set/')) return jsonRes({ data: makeDetailResponse(K8S_EXPLORER_DETAIL_KIND.DAEMON_SET), meta: { request_id: 'r-d' } });
        if (url.includes('/ingress/')) return jsonRes({ data: makeDetailResponse(K8S_EXPLORER_DETAIL_KIND.INGRESS), meta: { request_id: 'r-i' } });
        if (url.includes('/pvc/')) return jsonRes({ data: makeDetailResponse(K8S_EXPLORER_DETAIL_KIND.PVC), meta: { request_id: 'r-p' } });
      }
      if (url.includes('/workloads/k8s/workloads/deployment/prod/billing/logs')) {
        return sseRes([
          `event: pods\ndata: ${JSON.stringify({ matched_pods: 20, streaming_pods: 16, truncated: true, pods: [{ name: 'billing-a', phase: 'Running', container: 'web', ready: true }, { name: 'billing-b', phase: 'Running', container: 'web', ready: true }] })}\n\n`,
          `event: log\ndata: ${JSON.stringify({ pod: 'billing-a', container: 'web', ts: '2026-12-13T12:00:01Z', line: 'request ok 200' })}\n\n`,
          `event: log\ndata: ${JSON.stringify({ pod: 'billing-b', container: 'web', ts: '2026-12-13T12:00:02Z', line: 'healthcheck pass' })}\n\n`,
        ]);
      }
      if (url.includes('/api/v1/approvals')) return jsonRes({ data: [], meta: { request_id: 'r-ap' } });
      return jsonRes({ data: { cluster_id: CLUSTER_ID, items: [] }, meta: { request_id: 'r-def' } });
    });

    // 1. K8sCreateSecretDrawer -> v16 4-Eyes contains ZERO plaintext, creates Secret, wipes memory on close
    const csWrap = mount(K8sCreateSecretDrawer, {
      props: { open: true, clusterId: CLUSTER_ID, defaultNamespace: 'prod', requireFourEyes: true },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();
    const nameIn = document.body.querySelector<HTMLInputElement>('[data-testid="k8s-create-secret-name"]')!;
    nameIn.value = 'api-secret';
    nameIn.dispatchEvent(new Event('input'));
    const keyIn = document.body.querySelector<HTMLInputElement>('[data-testid="k8s-create-secret-key-0"]')!;
    keyIn.value = 'DB_PASS';
    keyIn.dispatchEvent(new Event('input'));
    const valIn = document.body.querySelector<HTMLInputElement>('[data-testid="k8s-create-secret-val-0"]')!;
    valIn.value = syntheticSecretVal;
    valIn.dispatchEvent(new Event('input'));
    await flushPromises();
    await nextTick();

    const expectedV16 = canonicalJsonStringify(
      await buildK8sSecretCreateApprovalPayload({
        clusterId: CLUSTER_ID,
        namespace: 'prod',
        name: 'api-secret',
        secretType: CREATE_K8S_SECRET_TYPE.OPAQUE,
        entries: [{ key: 'DB_PASS', encoding: K8S_SECRET_CREATE_ENCODING.UTF8, value: syntheticSecretVal }],
      }),
    );
    const barText = document.body.querySelector('[data-testid="four-eyes-approval-bar"]')?.textContent ?? '';
    expect(barText).toContain(expectedV16);
    expect(barText).not.toContain(syntheticSecretVal);

    const aprIn = document.body.querySelector<HTMLInputElement>('[data-testid="k8s-create-secret-approval-input"]')!;
    aprIn.value = APR_V16;
    aprIn.dispatchEvent(new Event('input'));
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="k8s-create-secret-submit-btn"]')?.click();
    await flushPromises();
    expect(createdBodies).toHaveLength(1);
    expect(app.requestStepUp).toHaveBeenCalledWith(
      expect.objectContaining({
        action: STEP_UP_K8S_SECRET_MUTATE,
        targetId: `${CLUSTER_ID}:prod:api-secret`,
      }),
    );
    expect(ACTION_K8S_SECRET_MUTATE).toBe('k8s.secret.mutate');

    // Close and re-open -> previous secret values MUST be completely wiped from reactive state
    await csWrap.setProps({ open: false });
    await csWrap.setProps({ open: true });
    await nextTick();
    expect(document.body.querySelector<HTMLInputElement>('[data-testid="k8s-create-secret-val-0"]')?.value).toBe('');
    csWrap.unmount();

    // 2. K8sMultiPodLogsDrawer -> header counts, truncated badge, pod pills, search filter
    const mpWrap = mount(K8sMultiPodLogsDrawer, {
      props: { open: true, clusterId: CLUSTER_ID, kind: K8S_MULTIPOD_LOG_KIND.DEPLOYMENT, namespace: 'prod', name: 'billing' },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    await nextTick();
    expect(document.body.querySelector('[data-testid="multipod-counts-badge"]')?.textContent).toContain('16 / 20');
    expect(document.body.querySelector('[data-testid="multipod-truncated-badge"]')).not.toBeNull();
    expect(document.body.textContent).toContain('request ok 200');
    expect(document.body.textContent).toContain('healthcheck pass');
    mpWrap.unmount();

    // 3. K8sExtendedResourceInspectorDrawer renders structured details for ALL 5 Stage-9 kinds
    const kindChecks: Array<[string, string]> = [
      [K8S_OPS_EXPLORER_KIND.JOB, 'NonIndexed'],
      [K8S_OPS_EXPLORER_KIND.STATEFULSET, 'pg-headless'],
      [K8S_OPS_EXPLORER_KIND.DAEMONSET, 'node-exporter'],
      [K8S_OPS_EXPLORER_KIND.INGRESS, 'api.example.com'],
      [K8S_OPS_EXPLORER_KIND.PVC, 'gp3-encrypted'],
    ];
    for (const [kind, marker] of kindChecks) {
      const extWrap = mount(K8sExtendedResourceInspectorDrawer, {
        props: {
          open: true,
          clusterId: CLUSTER_ID,
          target: {
            cluster_id: CLUSTER_ID,
            kind,
            namespace: 'prod',
            name: `demo-${kind}`,
            status: 'Ready',
            summary: 'ok',
            created_at: '2026-12-13T10:00:00Z',
            unschedulable: null,
            containers: ['app'],
            node_name: null,
            reason: null,
            message: null,
            event_type: null,
            count: null,
            involved_object: null,
          },
        },
        global: { plugins: [ui] },
        attachTo: document.body,
      });
      await flushPromises();
      expect(document.body.textContent).toContain(marker);
      extWrap.unmount();
    }
  });

  it('Class 2 (Adversarial / Capability Gating): hides Create Secret without k8s:secrets_manage, hides Swarm Drain for non-admin, and WorkloadsView makes 0 forbidden fetches', async () => {
    const forbiddenUrls: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (
        url.includes('/api/v1/hosts') ||
        url.includes('/api/v1/agents') ||
        url.includes('/api/v1/workloads/docker/stacks') ||
        url.includes('/api/v1/workloads/registries') ||
        url.includes('/api/v1/settings')
      ) {
        forbiddenUrls.push(url);
        return jsonRes({ error: { code: 'FORBIDDEN', message: 'Denied', request_id: 'r-403' } }, 403);
      }
      if (url.includes('/api/v1/workloads/k8s/resources')) {
        return jsonRes({
          data: {
            cluster_id: CLUSTER_ID,
            kind: 'secret',
            items: [
              {
                cluster_id: CLUSTER_ID,
                kind: 'secret',
                namespace: 'prod',
                name: 'db-creds',
                status: 'Active',
                summary: 'type=Opaque, 1 key(s)',
                created_at: '2026-12-13T10:00:00Z',
                unschedulable: null,
                containers: [],
                node_name: null,
                reason: null,
                message: null,
                event_type: null,
                count: null,
                involved_object: null,
              },
            ],
          },
          meta: { request_id: 'r-res' },
        });
      }
      if (url.includes('/api/v1/workloads/swarm/nodes')) {
        return jsonRes({ data: { docker_available: true, swarm_active: true, items: sampleSwarmNodes() }, meta: { request_id: 'r-sn' } });
      }
      if (url.includes('/api/v1/workloads')) {
        return jsonRes({ data: { k8s_configured: true, items: [] }, meta: { request_id: 'r-wl' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-def' } });
    });

    // Persona with ONLY k8s:read -> 0 docker/hosts/settings/registries fetches on WorkloadsView, NO Create Secret button!
    seedSession({
      id: OP_ID,
      role: 'operator',
      permissions: {
        workspace_id: WS_ID,
        user_id: OP_ID,
        base_role: 'operator',
        is_superadmin: false,
        custom_policy_only: true,
        assigned_roles: [],
        grants: [
          { effect: GRANT_EFFECT.ALLOW, capability: CAPABILITY.K8S_READ, resource_kind: RESOURCE_KIND.WILDCARD, resource_id: null },
        ],
        effective_capabilities: [CAPABILITY.K8S_READ],
      },
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/workloads');
    await router.isReady();
    const wlWrap = mount(WorkloadsView, { global: { plugins: [router, ui] } });
    await flushPromises();
    expect(forbiddenUrls).toEqual([]);
    expect(wlWrap.find('[data-testid="open-swarm-nodes-btn"]').exists()).toBe(false);
    wlWrap.unmount();

    const expWrap = mount(K8sResourceExplorerPanel, {
      props: {
        clusterId: CLUSTER_ID,
        namespace: 'all',
        isAdmin: false,
        isOperatorOrHigher: true,
        requireFourEyes: false,
      },
      global: { plugins: [ui] },
    });
    await flushPromises();
    await expWrap.find('[data-testid="k8s-kind-pill-secret"]').trigger('click');
    await flushPromises();
    expect(expWrap.find('[data-testid="k8s-create-secret-btn"]').exists()).toBe(false);
    expWrap.unmount();

    // Non-admin operator with docker:write sees ACTIVE button on SwarmNodesDrawer, NEVER Pause/Drain
    seedSession({ role: 'operator' });
    const opNodes = mount(SwarmNodesDrawer, {
      props: { open: true, managerNodeId: NODE_MGR, dockerNodes: [], requireFourEyes: true },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    expect(document.body.querySelector('[data-testid="swarm-node-drain-sw-node-wrk-2"]')).toBeNull();
    expect(document.body.querySelector('[data-testid="swarm-node-pause-sw-node-wrk-2"]')).toBeNull();
    opNodes.unmount();
  });

  it('Class 3 (Backpressure & Unmount Cleanup): K8sMultiPodLogsDrawer bounds buffer at 2,000 lines and aborts SSE on unmount', async () => {
    seedSession({ role: 'admin' });
    let capturedSignal: AbortSignal | undefined;

    const overflowChunks: string[] = [
      `event: pods\ndata: ${JSON.stringify({ matched_pods: 1, streaming_pods: 1, truncated: false, pods: [{ name: 'api-0', phase: 'Running', container: 'app', ready: true }] })}\n\n`,
    ];
    for (let i = 0; i < MAX_MULTIPOD_LOG_BUFFER_LINES + 150; i += 1) {
      overflowChunks.push(
        `event: log\ndata: ${JSON.stringify({ pod: 'api-0', container: 'app', ts: null, line: `line-${i}` })}\n\n`,
      );
    }

    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(sseRes(overflowChunks));
    const boundedWrap = mount(K8sMultiPodLogsDrawer, {
      props: { open: true, clusterId: CLUSTER_ID, kind: K8S_MULTIPOD_LOG_KIND.JOB, namespace: 'prod', name: 'etl' },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    await nextTick();
    expect(document.body.querySelectorAll('[data-testid="multipod-log-row"]').length).toBe(MAX_MULTIPOD_LOG_BUFFER_LINES);
    expect(document.body.querySelector('[data-testid="multipod-evicted-badge"]')?.textContent).toContain('150');
    boundedWrap.unmount();

    // Pending SSE stream aborted immediately on unmount
    vi.spyOn(globalThis, 'fetch').mockImplementationOnce((_input, init) => {
      capturedSignal = init?.signal ?? undefined;
      return new Promise<Response>((_resolve, reject) => {
        capturedSignal?.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')));
      });
    });
    const pendingWrap = mount(K8sMultiPodLogsDrawer, {
      props: { open: true, clusterId: CLUSTER_ID, kind: K8S_MULTIPOD_LOG_KIND.DEPLOYMENT, namespace: 'prod', name: 'api' },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();
    expect(capturedSignal?.aborted).toBe(false);
    pendingWrap.unmount();
    expect(capturedSignal?.aborted).toBe(true);
  });

  it('Review Regressions: single SSE stream from Explorer->WorkloadsView, fail-closed empty UUIDs, UTF-8 Docker creds + type switch wipe, and custom_policy_only viewer parity', async () => {
    seedSession({ role: 'admin', governanceMode: 'solo_devops' });
    let multiPodFetchCount = 0;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/workloads/k8s/workloads/deployment/prod/billing/logs')) {
        multiPodFetchCount += 1;
        return sseRes([
          `event: pods\ndata: ${JSON.stringify({ matched_pods: 1, streaming_pods: 1, truncated: false, pods: [{ name: 'billing-0', phase: 'Running', container: 'web', ready: true }] })}\n\n`,
          `event: log\ndata: ${JSON.stringify({ pod: 'billing-0', container: 'web', ts: null, line: 'single stream ok' })}\n\n`,
        ]);
      }
      if (url.includes('/workloads/k8s/resources')) {
        return jsonRes({
          data: {
            cluster_id: CLUSTER_ID,
            kind: 'deployment',
            items: [
              {
                cluster_id: CLUSTER_ID,
                kind: 'deployment',
                namespace: 'prod',
                name: 'billing',
                status: 'Ready',
                summary: '1/1 ready',
                created_at: '2026-12-13T10:00:00Z',
                unschedulable: null,
                containers: ['web'],
                node_name: null,
                reason: null,
                message: null,
                event_type: null,
                count: null,
                involved_object: null,
              },
            ],
          },
          meta: { request_id: 'r-dep' },
        });
      }
      if (url.includes('/workloads/swarm/nodes')) {
        return jsonRes({ data: { docker_available: true, swarm_active: true, items: sampleSwarmNodes() }, meta: { request_id: 'r-sn' } });
      }
      if (url.includes('/api/v1/workloads')) {
        return jsonRes({ data: { k8s_configured: true, items: [] }, meta: { request_id: 'r-wl' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-def' } });
    });

    // 1. Clicking Multi-Pod Logs inside K8sResourceExplorerPanel mounted in WorkloadsView opens EXACTLY 1 SSE stream
    const router = createAppRouter(createMemoryHistory());
    await router.push('/workloads?tab=explorer');
    await router.isReady();
    const wlWrap = mount(WorkloadsView, { global: { plugins: [router, ui] }, attachTo: document.body });
    await flushPromises();
    await wlWrap.find('[data-testid="k8s-kind-pill-deployment"]').trigger('click');
    await flushPromises();
    await wlWrap.find('[data-testid="k8s-multipod-logs-btn-prod-billing"]').trigger('click');
    await flushPromises();
    expect(multiPodFetchCount).toBe(1);
    wlWrap.unmount();

    // 2. Fail-closed empty clusterId in K8sCreateSecretDrawer & empty managerNodeId in SwarmNodesDrawer
    const noClusterSec = mount(K8sCreateSecretDrawer, {
      props: { open: true, clusterId: '', defaultNamespace: 'prod', requireFourEyes: false },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();
    expect(document.body.querySelector('[data-testid="k8s-create-secret-no-cluster-alert"]')).not.toBeNull();
    expect(
      (document.body.querySelector('[data-testid="k8s-create-secret-submit-btn"]') as HTMLButtonElement).disabled,
    ).toBe(true);
    noClusterSec.unmount();

    const noMgrSwarm = mount(SwarmNodesDrawer, {
      props: { open: true, managerNodeId: '', dockerNodes: [], requireFourEyes: false },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    document.body.querySelector<HTMLButtonElement>('[data-testid="swarm-node-drain-sw-node-wrk-2"]')?.click();
    await nextTick();
    expect(document.body.querySelector('[data-testid="swarm-avail-no-manager-alert"]')).not.toBeNull();
    expect(
      (document.body.querySelector('[data-testid="swarm-avail-confirm-btn"]') as HTMLButtonElement).disabled,
    ).toBe(true);
    noMgrSwarm.unmount();

    // 3. UTF-8 Docker credentials do not crash btoa() & switching secretType wipes previous entries
    const utf8Sec = mount(K8sCreateSecretDrawer, {
      props: { open: true, clusterId: CLUSTER_ID, defaultNamespace: 'prod', requireFourEyes: false },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();
    const typeSel = document.body.querySelector<HTMLSelectElement>('[data-testid="k8s-create-secret-type"]')!;
    typeSel.value = CREATE_K8S_SECRET_TYPE.DOCKER_CONFIG_JSON;
    typeSel.dispatchEvent(new Event('change'));
    await nextTick();
    const nameInput = document.body.querySelector<HTMLInputElement>('[data-testid="k8s-create-secret-name"]')!;
    nameInput.value = 'utf8-reg';
    nameInput.dispatchEvent(new Event('input'));
    const textInputs = Array.from(document.body.querySelectorAll<HTMLInputElement>('.entries-card input'));
    textInputs[0].value = 'registry.example.com';
    textInputs[0].dispatchEvent(new Event('input'));
    textInputs[1].value = 'üser';
    textInputs[1].dispatchEvent(new Event('input'));
    textInputs[2].value = ['päss', 'wörd', '🚀'].join('-');
    textInputs[2].dispatchEvent(new Event('input'));
    await flushPromises();
    await nextTick();
    expect(
      (document.body.querySelector('[data-testid="k8s-create-secret-submit-btn"]') as HTMLButtonElement).disabled,
    ).toBe(false);
    // Switch back to Opaque -> entries cleared, no stale secret left in reactive state
    typeSel.value = CREATE_K8S_SECRET_TYPE.OPAQUE;
    typeSel.dispatchEvent(new Event('change'));
    await nextTick();
    expect(document.body.querySelector<HTMLInputElement>('[data-testid="k8s-create-secret-val-0"]')?.value).toBe('');
    utf8Sec.unmount();

    // 4. custom_policy_only persona with base_role='viewer' + docker:write & k8s:secrets_manage
    seedSession({
      id: OP_ID,
      role: 'viewer',
      permissions: {
        workspace_id: WS_ID,
        user_id: OP_ID,
        base_role: 'viewer',
        is_superadmin: false,
        custom_policy_only: true,
        assigned_roles: [],
        grants: [
          { effect: GRANT_EFFECT.ALLOW, capability: CAPABILITY.DOCKER_READ, resource_kind: RESOURCE_KIND.WILDCARD, resource_id: null },
          { effect: GRANT_EFFECT.ALLOW, capability: CAPABILITY.DOCKER_WRITE, resource_kind: RESOURCE_KIND.WILDCARD, resource_id: null },
          { effect: GRANT_EFFECT.ALLOW, capability: CAPABILITY.K8S_READ, resource_kind: RESOURCE_KIND.WILDCARD, resource_id: null },
          { effect: GRANT_EFFECT.ALLOW, capability: CAPABILITY.K8S_SECRETS_MANAGE, resource_kind: RESOURCE_KIND.WILDCARD, resource_id: null },
        ],
        effective_capabilities: [CAPABILITY.DOCKER_READ, CAPABILITY.DOCKER_WRITE, CAPABILITY.K8S_READ, CAPABILITY.K8S_SECRETS_MANAGE],
      },
    });

    const svcDetailPolicy = mount(SwarmServiceDetailDrawer, {
      props: { open: true, workload: sampleSwarmWorkload(), registries: [], initialTab: 'tasks' },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    expect(document.body.querySelector('[data-testid="swarm-svc-tab-update"]')).not.toBeNull();
    svcDetailPolicy.unmount();

    const expPolicy = mount(K8sResourceExplorerPanel, {
      props: { clusterId: CLUSTER_ID, namespace: 'all', isAdmin: false, isOperatorOrHigher: false, requireFourEyes: false },
      global: { plugins: [ui] },
    });
    await flushPromises();
    await expPolicy.find('[data-testid="k8s-kind-pill-secret"]').trigger('click');
    await flushPromises();
    expect(expPolicy.find('[data-testid="k8s-create-secret-btn"]').exists()).toBe(true);
    expPolicy.unmount();

    const ksSecPolicy = mount(K8sCreateSecretDrawer, {
      props: { open: true, clusterId: CLUSTER_ID, defaultNamespace: 'kube-system', requireFourEyes: false },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();
    expect(document.body.querySelector('[data-testid="k8s-create-secret-kubesys-admin-alert"]')).not.toBeNull();
    expect(
      (document.body.querySelector('[data-testid="k8s-create-secret-submit-btn"]') as HTMLButtonElement).disabled,
    ).toBe(true);
    ksSecPolicy.unmount();
  });
});
