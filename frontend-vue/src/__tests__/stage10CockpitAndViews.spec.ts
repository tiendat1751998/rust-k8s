import { nextTick } from 'vue';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ui from '@nuxt/ui/vue-plugin';
import {
  ACTION_HOST_K8S_ETCD_RECOVER,
  ACTION_HOST_SECURITY_HARDENING,
} from '@/api/approvals';
import {
  DISCOVERY_ITEM_KIND,
  DISCOVERY_SEVERITY,
  ONBOARD_DISCOVERED_TARGET,
  type HostSummaryDto,
} from '@/api/hosts';
import { CAPABILITY, GRANT_EFFECT, RESOURCE_KIND } from '@/api/iam';
import { K8S_FINDING_CODE, K8S_REMEDIATION_KIND, RESCUE_MODAL_TARGET } from '@/api/k8sRescue';
import { createAppRouter } from '@/router';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import ClusterModal from '@/components/hosts/ClusterModal.vue';
import DiscoveredInfraBanner, {
  COCKPIT_TAB,
} from '@/components/hosts/DiscoveredInfraBanner.vue';
import EnrollAgentModal from '@/components/hosts/EnrollAgentModal.vue';
import HostSecurityHardeningPanel from '@/components/hosts/HostSecurityHardeningPanel.vue';
import K8sNodeRescueDrawer from '@/components/hosts/K8sNodeRescueDrawer.vue';
import K8sRemediateModal from '@/components/hosts/K8sRemediateModal.vue';
import NodeCockpitDrawer from '@/components/hosts/NodeCockpitDrawer.vue';
import HostsView from '@/views/HostsView.vue';
import WorkloadsView from '@/views/WorkloadsView.vue';

const WS_A = 'aaaaaaaa-1111-4111-8111-111111111101';
const WS_B = 'bbbbbbbb-2222-4222-8222-222222222202';
const NODE_MASTER = '11111111-1111-4111-8111-111111111101';
const NODE_WORKER = '22222222-2222-4222-8222-222222222202';
const CLUSTER_NEW = '33333333-3333-4333-8333-333333333303';

const SYNTH_JWT = ['jwt', 'stage10', 'cockpit'].join('-');
const SYNTH_ENROLL_TOK = ['k8se', 'stage10', 'spiffe', 'testtoken'].join('_');
const SYNTH_PUBKEY_HEX = 'a'.repeat(64);

function jsonRes(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function makeHost(overrides: Partial<HostSummaryDto> = {}): HostSummaryDto {
  return {
    id: NODE_MASTER,
    workspace_id: WS_A,
    hostname: 'k8smater',
    node_kind: 'kubernetes',
    runtime_kind: 'kubernetes',
    status: 'online',
    os_arch: 'linux/amd64',
    agent_version: '0.10.0',
    tunnel_connected: true,
    tunnel_rtt_ms: 4,
    cpu_pct: 18,
    mem_pct: 42,
    disk_pct: 31,
    cluster_id: null,
    drained: false,
    checked_at: '2026-12-15T00:00:00Z',
    discovered_capabilities: {
      k8s_control_plane: true,
      unauth_docker_tcp_2375: true,
      unprotected_redis_6379: true,
    },
    ...overrides,
  } as HostSummaryDto;
}

function seedAdmin(wsId = WS_A): void {
  const auth = useAuthStore();
  auth.setSession(SYNTH_JWT, {
    id: 'user-adm-1',
    email: 'admin@local',
    display_name: 'Admin',
    role: 'admin',
    workspace_id: wsId,
    totp_enabled: true,
    is_superadmin: false,
    governance_mode: 'solo_devops',
    workspaces: [
      { id: WS_A, name: 'Prod Ops', role: 'admin', governance_mode: 'solo_devops' },
      { id: WS_B, name: 'Staging Ops', role: 'admin', governance_mode: 'solo_devops' },
    ],
  });
}

describe('Stage 10 Wave 10.3A — Cockpit, Zero-SSH Flows & Flattened Views', () => {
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

  it('DiscoveredInfraBanner gates on hosts:read, jumps to cockpit tabs, and onboards K8s cluster with confirmed worker_node_ids', async () => {
    const router = createAppRouter(createMemoryHistory());
    await router.push('/hosts');
    await router.isReady();

    // 1. IAM check: persona without hosts:read makes ZERO fetches
    seedAdmin();
    useAuthStore().setPermissions({
      workspace_id: WS_A,
      user_id: 'u-deploy-only',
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
          resource_kind: RESOURCE_KIND.WILDCARD,
          resource_id: null,
        },
      ],
    });
    const deniedSpy = vi.spyOn(globalThis, 'fetch');
    const deniedWrap = mount(DiscoveredInfraBanner, {
      global: { plugins: [router, ui] },
    });
    await flushPromises();
    expect(deniedSpy).not.toHaveBeenCalled();
    expect(deniedWrap.find('[data-testid="discovered-infra-banner"]').exists()).toBe(false);
    deniedWrap.unmount();

    // 2. Admin flow: discoveries sorted critical -> warning -> info + Zero-SSH onboarding modal
    useAuthStore().clearSession();
    seedAdmin();
    const app = useAppStore();
    const onboardBodies: Record<string, unknown>[] = [];
    const masterHost = makeHost();
    const workerHost = makeHost({
      id: NODE_WORKER,
      hostname: 'k8sworker',
      discovered_capabilities: { k8s_worker: true },
    });

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.endsWith('/api/v1/hosts/discoveries') && method === 'GET') {
        return jsonRes({
          data: [
            {
              node_id: NODE_MASTER,
              hostname: 'k8smater',
              kind: DISCOVERY_ITEM_KIND.K8S_CLUSTER_READY_TO_ONBOARD,
              severity: DISCOVERY_SEVERITY.INFO,
              title: 'Kubernetes cluster ready to onboard',
              summary: 'Detected kube-apiserver and local admin.conf.',
              recommended_action: 'onboard_k8s_host_local',
              already_onboarded: false,
            },
            {
              node_id: NODE_MASTER,
              hostname: 'k8smater',
              kind: DISCOVERY_ITEM_KIND.K8S_ETCD_CORRUPT,
              severity: DISCOVERY_SEVERITY.CRITICAL,
              title: 'Etcd bbolt corruption detected',
              summary: 'etcd static pod failing with freelist panic.',
              recommended_action: 'open_k8s_rescue_v2',
              already_onboarded: false,
            },
            {
              node_id: NODE_MASTER,
              hostname: 'k8smater',
              kind: DISCOVERY_ITEM_KIND.UNAUTH_DOCKER_TCP_2375,
              severity: DISCOVERY_SEVERITY.WARNING,
              title: 'Unauthenticated Docker TCP :2375 exposed',
              summary: 'Docker daemon is listening on 0.0.0.0:2375.',
              recommended_action: 'open_host_hardening',
              already_onboarded: false,
            },
          ],
          meta: { request_id: 'r-disc' },
        });
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_MASTER}/onboard-discovered`) && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        onboardBodies.push(body);
        return jsonRes({
          data: {
            cluster_id: CLUSTER_NEW,
            cluster_name: body.cluster_name,
            kind: 'kubernetes',
            connection_mode: 'agent_tunnel',
            auth_mode: 'host_local_kubeconfig',
            relay_node_id: NODE_MASTER,
            created: true,
            bound_node_ids: [NODE_MASTER, NODE_WORKER],
          },
          meta: { request_id: 'r-onb' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrap = mount(DiscoveredInfraBanner, {
      props: { hosts: [masterHost, workerHost] },
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();

    const rows = wrap.findAll('[data-testid="discovery-item-row"]');
    expect(rows).toHaveLength(3);
    expect(rows.map((r) => r.attributes('data-severity'))).toEqual([
      DISCOVERY_SEVERITY.CRITICAL,
      DISCOVERY_SEVERITY.WARNING,
      DISCOVERY_SEVERITY.INFO,
    ]);

    await wrap.find('[data-testid="discovery-action-etcd-rescue"]').trigger('click');
    await wrap.find('[data-testid="discovery-action-hardening"]').trigger('click');
    expect(wrap.emitted('open-cockpit')).toEqual([
      [{ nodeId: NODE_MASTER, tab: COCKPIT_TAB.K8S_RESCUE }],
      [{ nodeId: NODE_MASTER, tab: COCKPIT_TAB.HARDENING }],
    ]);

    await wrap.find('[data-testid="discovery-action-onboard"]').trigger('click');
    await flushPromises();
    expect(document.body.querySelector('[data-testid="onboard-discovered-modal"]')).not.toBeNull();
    const workerCb = document.body.querySelector<HTMLInputElement>(
      '[data-testid="onboard-worker-checkbox-k8sworker"]',
    );
    expect(workerCb?.checked).toBe(true);

    const confirmBtn = document.body.querySelector<HTMLButtonElement>(
      '[data-testid="onboard-confirm-btn"]',
    );
    confirmBtn?.click();
    await nextTick();
    expect(app.stepUpPrompt?.action).toBe('cluster.mutate');
    app.confirmSoloDirect();
    await flushPromises();

    expect(onboardBodies).toHaveLength(1);
    expect(onboardBodies[0]).toMatchObject({
      target: ONBOARD_DISCOVERED_TARGET.K8S_HOST_LOCAL,
      worker_node_ids: [NODE_WORKER],
    });

    wrap.unmount();
  });

  it('HostSecurityHardeningPanel executes Dry-Run and Live Apply with Step-Up and renders step report + preserved ports', async () => {
    seedAdmin();
    const app = useAppStore();
    const postBodies: Record<string, unknown>[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.endsWith(`/api/v1/hosts/${NODE_MASTER}/security-hardening`) && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        postBodies.push(body);
        return jsonRes({
          data: {
            dry_run: body.dry_run,
            docker_tcp_2375_closed: !body.dry_run,
            redis_6379_restricted: !body.dry_run,
            firewall_safe_active: !body.dry_run,
            preserved_ports: ['22/tcp', '6443/tcp', '8443/tcp'],
            steps: [
              {
                step: 'close_docker_tcp_2375',
                status: body.dry_run ? 'would_apply' : 'applied',
                detail: 'Removed -H tcp://0.0.0.0:2375',
              },
            ],
          },
          meta: { request_id: 'r-hard' },
        });
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_MASTER}/capability-leases`) && method === 'GET') {
        return jsonRes({
          data: { node_id: NODE_MASTER, active_lease: null, history: [] },
          meta: { request_id: 'r-lg' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrap = mount(HostSecurityHardeningPanel, {
      props: { host: makeHost(), isAdmin: true, workspaceId: WS_A },
      global: { plugins: [ui] },
    });
    await flushPromises();

    // Switch to Apply Live mode and execute
    await wrap.find('[data-testid="hardening-mode-apply"]').trigger('click');
    const clickPromise = wrap.find('[data-testid="hardening-execute-btn"]').trigger('click');
    await nextTick();
    expect(app.stepUpPrompt?.action).toBe(ACTION_HOST_SECURITY_HARDENING);
    app.confirmSoloDirect();
    await clickPromise;
    await flushPromises();

    expect(postBodies).toHaveLength(1);
    expect(postBodies[0]).toEqual({
      dry_run: false,
      close_docker_tcp_2375: true,
      restrict_redis_6379_to_local_and_lan: true,
      ensure_lan_safe_host_firewall: true,
    });
    expect(wrap.find('[data-testid="hardening-report"]').text()).toContain('22/tcp');
    expect(wrap.find('[data-testid="hardening-report"]').text()).toContain('close_docker_tcp_2375');
    wrap.unmount();
  });

  it('K8sNodeRescueDrawer + K8sRemediateModal render static_pod_diagnostics, etcd_corruption_detail, and execute v19 Etcd Repair with zero SSH env banners', async () => {
    seedAdmin();
    const app = useAppStore();
    const remediateBodies: Record<string, unknown>[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.includes(`/api/v1/hosts/${NODE_MASTER}/k8s-rescue/inspect`)) {
        return jsonRes({
          data: {
            checked_at: '2026-12-15T00:00:00Z',
            services: [],
            ports: [{ port: 6443, label: 'API Server', listening: false }],
            swap_active: false,
            swap_entries: [],
            disk_checks: [],
            crictl_available: true,
            static_pods: [],
            static_pod_diagnostics: [
              {
                name: 'etcd',
                manifest_present: true,
                status: 'exited',
                last_error: 'panic: freelist page 42 out of bounds',
              },
            ],
            etcd_corruption_detail: 'bbolt freelist corruption in /var/lib/etcd/member/snap/db',
            pki_dir_present: true,
            pki_certs: [],
            journal_tails: [],
            findings: [
              {
                code: K8S_FINDING_CODE.ETCD_BBOLT_CORRUPTION,
                severity: 'critical',
                summary: 'etcd member bbolt DB corrupted',
                detail: 'freelist mismatch',
              },
            ],
          },
          meta: { request_id: 'r-rh' },
        });
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_MASTER}/k8s-rescue/remediate`) && method === 'POST') {
        remediateBodies.push(JSON.parse(String(init?.body ?? '{}')));
        return jsonRes({
          data: {
            action: K8S_REMEDIATION_KIND.REPAIR_ETCD_DATA_DIR,
            succeeded: true,
            dry_run: false,
            duration_ms: 420,
            summary: 'Etcd re-bootstrapped cleanly; PKI preserved.',
            output: 'Backup archived, clean member initialized.',
          },
          meta: { request_id: 'r-rr' },
        });
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_MASTER}/capability-leases`)) {
        return jsonRes({
          data: { node_id: NODE_MASTER, active_lease: null, history: [] },
          meta: { request_id: 'r-lg' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const host = makeHost();
    const drawerWrap = mount(K8sNodeRescueDrawer, {
      props: {
        open: true,
        embedded: true,
        host,
        isAdmin: true,
        isOperatorOrHigher: true,
      },
      global: { plugins: [ui] },
    });
    await flushPromises();

    expect(drawerWrap.find('[data-testid="etcd-corruption-banner"]').text()).toContain(
      'bbolt freelist corruption',
    );
    expect(drawerWrap.find('[data-testid="static-pod-diagnostics-list"]').text()).toContain(
      'panic: freelist page 42',
    );
    expect(drawerWrap.text()).not.toContain('AGENT_ALLOWED_K8S_REMEDIATIONS');

    // Toggle clean re-bootstrap checkbox & open remediate modal
    await drawerWrap.find('[data-testid="rescue-etcd-clean-rebootstrap-toggle"]').setValue(true);
    await drawerWrap.find('[data-testid="rescue-card-repair_etcd_data_dir"]').trigger('click');
    const emittedTarget = drawerWrap.emitted('remediate')?.[0]?.[0] as {
      kind: typeof RESCUE_MODAL_TARGET.K8S;
      action: { kind: string; allow_clean_rebootstrap_on_unrecoverable: boolean };
    };
    expect(emittedTarget.action).toEqual({
      kind: K8S_REMEDIATION_KIND.REPAIR_ETCD_DATA_DIR,
      allow_clean_rebootstrap_on_unrecoverable: true,
    });

    const modalWrap = mount(K8sRemediateModal, {
      props: {
        open: true,
        host,
        target: {
          kind: RESCUE_MODAL_TARGET.K8S,
          action: {
            kind: K8S_REMEDIATION_KIND.REPAIR_ETCD_DATA_DIR,
            allow_clean_rebootstrap_on_unrecoverable: true,
          },
          label: 'Repair Etcd Control-Plane',
          description: '2-Tier Etcd recovery',
          requiresFourEyes: true,
        },
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    expect(document.body.textContent).not.toContain('AGENT_ALLOWED_K8S_REMEDIATIONS');

    document.body
      .querySelector('[data-testid="k8s-remediate-form"]')
      ?.dispatchEvent(new Event('submit', { cancelable: true }));
    await nextTick();
    expect(app.stepUpPrompt?.action).toBe(ACTION_HOST_K8S_ETCD_RECOVER);
    app.confirmSoloDirect();
    await flushPromises();

    expect(remediateBodies).toHaveLength(1);
    expect(remediateBodies[0]).toEqual({
      action: {
        kind: K8S_REMEDIATION_KIND.REPAIR_ETCD_DATA_DIR,
        allow_clean_rebootstrap_on_unrecoverable: true,
      },
    });

    modalWrap.unmount();
    drawerWrap.unmount();
  });

  it('ClusterModal defaults to Zero-SSH HostLocalKubeconfig with EntityTargetSelect and EnrollAgentModal defaults to SPIFFE mTLS with LES-030 wipe', async () => {
    seedAdmin();
    const app = useAppStore();
    const clusterPosts: Record<string, unknown>[] = [];
    const enrollPosts: Record<string, unknown>[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.endsWith('/api/v1/clusters') && method === 'POST') {
        clusterPosts.push(JSON.parse(String(init?.body ?? '{}')));
        return jsonRes({ data: { id: CLUSTER_NEW }, meta: { request_id: 'r-cl' } }, 201);
      }
      if (url.endsWith('/api/v1/agents/command-verify-key') && method === 'GET') {
        return jsonRes({
          data: { command_verify_pubkey_hex: SYNTH_PUBKEY_HEX },
          meta: { request_id: 'r-vk' },
        });
      }
      if (url.endsWith('/api/v1/hosts/enroll-tokens') && method === 'POST') {
        enrollPosts.push(JSON.parse(String(init?.body ?? '{}')));
        return jsonRes({
          data: {
            token: SYNTH_ENROLL_TOK,
            workspace_id: WS_A,
            node_name: 'edge-01',
            expires_at: new Date(Date.now() + 900_000).toISOString(),
          },
          meta: { request_id: 'r-et' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    // 1. ClusterModal Zero-SSH default
    const clusterWrap = mount(ClusterModal, {
      props: { open: true, hosts: [makeHost()] },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    expect(
      document.body
        .querySelector('[data-testid="cluster-auth-host_local_kubeconfig"]')
        ?.getAttribute('aria-pressed'),
    ).toBe('true');
    const relaySelect = document.body.querySelector<HTMLSelectElement>(
      '[data-testid="cluster-relay-select"]',
    );
    expect(relaySelect?.value).toBe(NODE_MASTER);
    expect(relaySelect?.textContent).toContain('k8smater');

    const nameInput = document.body.querySelector<HTMLInputElement>(
      '[data-testid="cluster-name-input"]',
    );
    if (nameInput) {
      nameInput.value = 'prod-zero-ssh';
      nameInput.dispatchEvent(new Event('input'));
    }
    await nextTick();
    document.body
      .querySelector('[data-testid="cluster-form"]')
      ?.dispatchEvent(new Event('submit', { cancelable: true }));
    await nextTick();
    expect(app.stepUpPrompt?.action).toBe('cluster.mutate');
    app.confirmSoloDirect();
    await flushPromises();

    expect(clusterPosts).toHaveLength(1);
    expect(clusterPosts[0]).toEqual({
      name: 'prod-zero-ssh',
      kind: 'kubernetes',
      connection_mode: 'agent_tunnel',
      relay_node_id: NODE_MASTER,
      auth_mode: 'host_local_kubeconfig',
    });
    clusterWrap.unmount();

    // 2. EnrollAgentModal SPIFFE mTLS default + verify pubkey + LES-030 wipe
    const enrollWrap = mount(EnrollAgentModal, {
      props: { open: true, clusters: [] },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    expect(
      document.body.querySelector('[data-testid="enroll-mode-spiffe"]')?.getAttribute('aria-pressed'),
    ).toBe('true');
    expect(
      document.body.querySelector('[data-testid="enroll-verify-pubkey"]')?.textContent,
    ).toBe(SYNTH_PUBKEY_HEX);

    const hostInput = document.body.querySelector<HTMLInputElement>(
      '[data-testid="enroll-hostname-input"]',
    );
    if (hostInput) {
      hostInput.value = 'edge-01';
      hostInput.dispatchEvent(new Event('input'));
    }
    await nextTick();
    document.body
      .querySelector('.enroll-form')
      ?.dispatchEvent(new Event('submit', { cancelable: true }));
    await nextTick();
    app.confirmSoloDirect();
    await flushPromises();

    expect(enrollPosts).toHaveLength(1);
    expect(enrollPosts[0]).toEqual({ node_name: 'edge-01' });
    const snippetText =
      document.body.querySelector('[data-testid="enroll-spiffe-snippet"]')?.textContent ?? '';
    expect(snippetText).toContain(`AGENT_ENROLL_TOKEN="${SYNTH_ENROLL_TOK}"`);
    expect(snippetText).toContain('CONTROL_PLANE_URL="wss://');
    expect(snippetText).toContain('BUILDER=musl ./deploy-agent.sh <user>@edge-01');
    expect(snippetText).toContain(`AGENT_COMMAND_VERIFY_PUBKEY="${SYNTH_PUBKEY_HEX}"`);
    expect(document.body.textContent).not.toContain('/etc/k8s-agent/secrets.env');

    // LES-030 workspace switch immediately wipes issued token
    useAuthStore().setWorkspaceId(WS_B);
    await nextTick();
    expect(document.body.querySelector('[data-testid="enroll-spiffe-issued"]')).toBeNull();
    enrollWrap.unmount();
  });

  it('HostsView collapses to 3 operational tabs, opens 6-tab NodeCockpitDrawer on click, and WorkloadsView renders flattened 1-bar runtime switcher with IAM gating', async () => {
    seedAdmin();
    const router = createAppRouter(createMemoryHistory());
    await router.push('/hosts');
    await router.isReady();

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/hosts/discoveries')) {
        return jsonRes({ data: [], meta: { request_id: 'r-d' } });
      }
      if (url.includes('/api/v1/hosts') && !url.includes('capability-leases') && !url.includes('telemetry')) {
        return jsonRes({ data: [makeHost()], meta: { request_id: 'r-h' } });
      }
      if (url.includes('/capability-leases')) {
        return jsonRes({
          data: { node_id: NODE_MASTER, active_lease: null, history: [] },
          meta: { request_id: 'r-l' },
        });
      }
      if (url.includes('/telemetry/deep')) {
        return jsonRes({
          data: {
            checked_at: '2026-12-15T00:00:00Z',
            cpu_model: 'AMD EPYC',
            logical_cores: 4,
            per_core_pct: [18, 22, 16, 16],
            load_1m: 0.4,
            load_5m: 0.3,
            load_15m: 0.2,
            mem_used_bytes: 4 * 1024 ** 3,
            mem_total_bytes: 16 * 1024 ** 3,
            mem_available_bytes: 12 * 1024 ** 3,
            swap_used_bytes: 0,
            swap_total_bytes: 0,
            uptime_secs: 86_400,
            kernel_version: '6.8.0',
            os_pretty_name: 'Ubuntu 24.04',
            mounts: [],
            top_processes: [],
            network_interfaces: [],
            docker_containers: [],
            docker_available: true,
          },
          meta: { request_id: 'r-t' },
        });
      }
      if (url.includes('/api/v1/workloads')) {
        return jsonRes({
          data: { k8s_configured: true, items: [] },
          meta: { request_id: 'r-w' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const hostsWrap = mount(HostsView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // Strictly 3 top-level operational tabs
    const topTabs = hostsWrap.findAll('[role="tablist"] [role="tab"]');
    expect(topTabs.map((t) => t.text().replace(/\s*\(\d+\)$/, '').trim())).toEqual([
      'Nodes',
      'Clusters & PG HA',
      'Security, Certificates & Drift',
    ]);

    // Clicking hostname opens unified 6-tab NodeCockpitDrawer + bottom dock
    await hostsWrap.find(`[data-testid="host-open-cockpit-${NODE_MASTER}"]`).trigger('click');
    await flushPromises();
    expect(document.body.querySelector('[data-testid="node-cockpit-drawer"]')).not.toBeNull();
    expect(document.body.querySelector('[data-testid="cockpit-tab-vitals"]')).not.toBeNull();
    expect(document.body.querySelector('[data-testid="cockpit-tab-services"]')).not.toBeNull();
    expect(document.body.querySelector('[data-testid="cockpit-tab-network"]')).not.toBeNull();
    expect(document.body.querySelector('[data-testid="cockpit-tab-files"]')).not.toBeNull();
    expect(document.body.querySelector('[data-testid="cockpit-tab-hardening"]')).not.toBeNull();
    expect(document.body.querySelector('[data-testid="cockpit-tab-k8s-rescue"]')).not.toBeNull();
    expect(document.body.querySelector('[data-testid="cockpit-bottom-dock"]')).not.toBeNull();
    hostsWrap.unmount();

    // WorkloadsView flattened 1-bar runtime switcher
    await router.push('/workloads');
    await router.isReady();
    const wlWrap = mount(WorkloadsView, {
      global: { plugins: [router, ui] },
    });
    await flushPromises();

    const runtimeBar = wlWrap.find('[data-testid="workloads-runtime-bar"]');
    expect(runtimeBar.exists()).toBe(true);
    expect(runtimeBar.find('[data-testid="wl-runtime-kubernetes"]').exists()).toBe(true);
    expect(runtimeBar.find('[data-testid="wl-runtime-docker"]').exists()).toBe(true);
    expect(runtimeBar.find('[data-testid="wl-runtime-swarm"]').exists()).toBe(true);
    expect(runtimeBar.find('[data-testid="wl-runtime-registries"]').exists()).toBe(true);
    wlWrap.unmount();
  });

  it('Review regressions: ClusterModal edit migration sends clear_credentials & preserves api_endpoint in 4-Eyes helper; scoped IAM personas emit zero unauthorized calls', async () => {
    // 1. ClusterModal edit migration to host_local_kubeconfig sends clear_credentials: true & preserves api_endpoint in 4-Eyes helper
    seedAdmin();
    const app = useAppStore();
    const putBodies: Record<string, unknown>[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith(`/api/v1/clusters/${CLUSTER_NEW}`) && init?.method === 'PUT') {
        putBodies.push(JSON.parse(String(init?.body ?? '{}')));
        return jsonRes({ data: { id: CLUSTER_NEW }, meta: { request_id: 'r-upd' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const editWrap = mount(ClusterModal, {
      props: {
        open: true,
        hosts: [makeHost()],
        requireFourEyes: true,
        cluster: {
          id: CLUSTER_NEW,
          name: 'legacy-k8s',
          kind: 'kubernetes',
          connection_mode: 'direct',
          relay_node_id: null,
          auth_mode: 'kubeconfig',
          api_endpoint: 'https://k8s-api.internal:6443',
          has_credentials: true,
          status: 'healthy',
          eks_cluster_name: null,
          aws_region: null,
          checked_at: null,
          last_error: null,
          created_at: '2026-12-15T00:00:00Z',
          updated_at: '2026-12-15T00:00:00Z',
        },
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // Switch to Agent Tunnel Relay -> Zero-SSH Master Agent Relay (host_local_kubeconfig), clear apiEndpoint, check clear_credentials
    document.body
      .querySelector<HTMLButtonElement>('[data-testid="cluster-mode-agent_tunnel"]')
      ?.click();
    await nextTick();
    document.body
      .querySelector<HTMLButtonElement>('[data-testid="cluster-auth-host_local_kubeconfig"]')
      ?.click();
    await nextTick();
    const epInput = document.body.querySelector<HTMLInputElement>('[data-testid="cluster-endpoint-input"]');
    if (epInput) {
      epInput.value = '';
      epInput.dispatchEvent(new Event('input'));
    }
    const clearCb = document.body.querySelector<HTMLInputElement>('input[type="checkbox"]');
    if (clearCb && !clearCb.checked) {
      clearCb.click();
    }
    await nextTick();

    // Verify 4-Eyes canonical payload preserves existing cluster api_endpoint when input is cleared
    const approvalBar = editWrap.findComponent({ name: 'FourEyesApprovalBar' });
    const boundPayload = approvalBar.exists()
      ? (approvalBar.props('payload') as Record<string, unknown> | null)
      : null;
    expect(boundPayload?.api_endpoint).toBe('https://k8s-api.internal:6443');

    document.body
      .querySelector('[data-testid="cluster-form"]')
      ?.dispatchEvent(new Event('submit', { cancelable: true }));
    await nextTick();
    app.confirmSoloDirect();
    await flushPromises();

    expect(putBodies).toHaveLength(1);
    expect(putBodies[0]).toMatchObject({
      auth_mode: 'host_local_kubeconfig',
      connection_mode: 'agent_tunnel',
      clear_credentials: true,
    });
    editWrap.unmount();

    // 2. Scoped docker:read-only persona on WorkloadsView lands on Docker & Compose with ZERO K8s calls/tabs
    const auth = useAuthStore();
    auth.setSession(SYNTH_JWT, {
      id: 'user-docker-ro',
      email: 'docker-ro@local',
      display_name: 'Docker Viewer',
      role: 'operator',
      workspace_id: WS_A,
      totp_enabled: false,
      governance_mode: 'team_four_eyes',
      workspaces: [{ id: WS_A, name: 'Workspace A', role: 'operator', governance_mode: 'team_four_eyes' }],
    });
    auth.setPermissions({
      workspace_id: WS_A,
      user_id: 'user-docker-ro',
      base_role: 'operator',
      is_superadmin: false,
      custom_policy_only: true,
      allowed_cluster_ids: null,
      allowed_namespaces: null,
      assigned_roles: [],
      effective_capabilities: [CAPABILITY.DOCKER_READ],
      grants: [
        {
          effect: GRANT_EFFECT.ALLOW,
          capability: CAPABILITY.DOCKER_READ,
          resource_kind: RESOURCE_KIND.WILDCARD,
          resource_id: null,
        },
      ],
    });

    const forbiddenHits: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (
        url.includes('/api/v1/clusters') ||
        url.includes('/k8s/') ||
        url.includes('/k8s-rescue/') ||
        url.includes('/journal')
      ) {
        forbiddenHits.push(url);
        return jsonRes({ error: { code: 'FORBIDDEN', message: 'Forbidden' } }, 403);
      }
      if (url.includes('/api/v1/workloads')) {
        return jsonRes({ data: { k8s_configured: false, items: [] }, meta: { request_id: 'r-w' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/workloads');
    await router.isReady();
    const dockerWl = mount(WorkloadsView, { global: { plugins: [router, ui] } });
    await flushPromises();

    expect(forbiddenHits).toEqual([]);
    expect(dockerWl.find('[data-testid="wl-runtime-kubernetes"]').exists()).toBe(false);
    expect(dockerWl.find('[data-testid="wl-runtime-docker"]').exists()).toBe(true);
    expect(dockerWl.find('[data-testid="wl-tab-deployments"]').exists()).toBe(false);
    expect(dockerWl.find('[data-testid="wl-tab-containers"]').exists()).toBe(true);
    dockerWl.unmount();

    // 3. Scoped k8s:read-only persona switching to Registries & Helm lands on Helm (NOT blank Registries)
    auth.setPermissions({
      workspace_id: WS_A,
      user_id: 'user-k8s-ro',
      base_role: 'operator',
      is_superadmin: false,
      custom_policy_only: true,
      allowed_cluster_ids: null,
      allowed_namespaces: null,
      assigned_roles: [],
      effective_capabilities: [CAPABILITY.K8S_READ],
      grants: [
        {
          effect: GRANT_EFFECT.ALLOW,
          capability: CAPABILITY.K8S_READ,
          resource_kind: RESOURCE_KIND.WILDCARD,
          resource_id: null,
        },
      ],
    });
    const k8sWl = mount(WorkloadsView, { global: { plugins: [router, ui] } });
    await flushPromises();
    expect(k8sWl.find('[data-testid="wl-runtime-kubernetes"]').exists()).toBe(true);
    expect(k8sWl.find('[data-testid="wl-runtime-docker"]').exists()).toBe(false);
    await k8sWl.find('[data-testid="wl-runtime-registries"]').trigger('click');
    await flushPromises();
    expect(k8sWl.find('[data-testid="k8s-subview-helm"]').attributes('aria-pressed')).toBe('true');
    expect(k8sWl.find('[data-testid="wl-section-images"]').exists()).toBe(false);
    k8sWl.unmount();

    // 4. Scoped hosts:read-only persona opening NodeCockpitDrawer K8s Rescue emits ZERO k8s-rescue/journal calls
    forbiddenHits.length = 0;
    auth.setPermissions({
      workspace_id: WS_A,
      user_id: 'user-hosts-ro',
      base_role: 'operator',
      is_superadmin: false,
      custom_policy_only: true,
      allowed_cluster_ids: null,
      allowed_namespaces: null,
      assigned_roles: [],
      effective_capabilities: [CAPABILITY.HOSTS_READ],
      grants: [
        {
          effect: GRANT_EFFECT.ALLOW,
          capability: CAPABILITY.HOSTS_READ,
          resource_kind: RESOURCE_KIND.WILDCARD,
          resource_id: null,
        },
      ],
    });
    const cockpitWrap = mount(NodeCockpitDrawer, {
      props: {
        open: true,
        host: makeHost(),
        initialTab: COCKPIT_TAB.K8S_RESCUE,
        isAdmin: false,
        isOperatorOrHigher: true,
        workspaceId: WS_A,
      },
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();
    expect(forbiddenHits).toEqual([]);
    expect(document.body.textContent).toContain('Kubernetes Node Rescue Restricted');
    cockpitWrap.unmount();

    // 5. DiscoveredInfraBanner disables K8s onboard without k8s:write and etcd rescue without sysops:read
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/hosts/discoveries')) {
        return jsonRes({
          data: [
            {
              node_id: NODE_MASTER,
              hostname: 'k8smater',
              kind: DISCOVERY_ITEM_KIND.K8S_ETCD_CORRUPT,
              severity: DISCOVERY_SEVERITY.CRITICAL,
              title: 'Etcd bbolt corrupt',
              summary: 'Repair required.',
              recommended_action: 'open_k8s_rescue_v2',
              already_onboarded: false,
            },
            {
              node_id: NODE_MASTER,
              hostname: 'k8smater',
              kind: DISCOVERY_ITEM_KIND.K8S_CLUSTER_READY_TO_ONBOARD,
              severity: DISCOVERY_SEVERITY.INFO,
              title: 'K8s ready',
              summary: 'Onboard available.',
              recommended_action: 'onboard_k8s_host_local',
              already_onboarded: false,
            },
          ],
          meta: { request_id: 'r-d' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });
    const bannerWrap = mount(DiscoveredInfraBanner, {
      props: { hosts: [makeHost()] },
      global: { plugins: [router, ui] },
    });
    await flushPromises();
    expect(
      bannerWrap.find('[data-testid="discovery-action-etcd-rescue"]').exists(),
    ).toBe(false);
    expect(
      bannerWrap.find('[data-testid="discovery-action-onboard"]').exists(),
    ).toBe(false);
    bannerWrap.unmount();
  });
});
