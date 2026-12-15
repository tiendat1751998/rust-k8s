import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { nextTick } from 'vue';
import ui from '@nuxt/ui/vue-plugin';
import type { IncidentDto } from '@/api/alerts';
import {
  canonicalJsonStringify,
  computeCanonicalSha256Hex,
  formatApprovalActionLabel,
} from '@/api/approvals';
import {
  ACTION_AGENT_TOKEN_ISSUE,
  buildAgentTokenIssueApprovalPayload,
  issueAgentToken,
  type ClusterSummaryDto,
} from '@/api/hosts';
import { RCA_ENGINE, RCA_STATUS, type IncidentRcaReportDto } from '@/api/m6Gov';
import {
  ACTION_APIKEY_CREATE,
  buildApiKeyCreateApprovalPayload,
  createApiKey,
} from '@/api/settings';
import IncidentRcaPanel from '@/components/alerts/IncidentRcaPanel.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import EnrollAgentModal from '@/components/hosts/EnrollAgentModal.vue';
import RbacAccessTab from '@/components/settings/RbacAccessTab.vue';
import HostsView from '@/views/HostsView.vue';
import { createAppRouter } from '@/router';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore, type AuthUserProfile } from '@/stores/authStore';

const WS_ID = '11111111-2222-4333-8444-555555555555';
const WS_ID_B = '11111111-2222-4333-8444-666666666666';
const USER_ADMIN = 'aaaa1111-2222-4333-8444-555555555555';
const CLUSTER_ID = 'bbbb1111-2222-4333-8444-555555555555';
const INCIDENT_ID = 'cccc1111-2222-4333-8444-555555555555';
const APPROVAL_ID = '01935a7b-4f10-7000-8000-000000000101';

const EXPECTED_RCA_NOTICE =
  'AI-assisted RCA summaries and remediation steps are generated from untrusted host/cluster telemetry. Verify commands and root cause independently before executing.';

function jsonRes(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function seedAuth(
  governanceMode: 'team_four_eyes' | 'solo_devops' = 'team_four_eyes',
): void {
  const profile: AuthUserProfile = {
    id: USER_ADMIN,
    email: 'admin@local',
    display_name: 'Admin User',
    role: 'admin',
    workspace_id: WS_ID,
    totp_enabled: governanceMode === 'team_four_eyes',
    governance_mode: governanceMode,
    active_admin_count: governanceMode === 'solo_devops' ? 1 : 2,
    workspaces: [
      {
        id: WS_ID,
        name: 'Prod Ops',
        role: 'admin',
        governance_mode: governanceMode,
        active_admin_count: governanceMode === 'solo_devops' ? 1 : 2,
      },
    ],
  };
  useAuthStore().setSession('jwt-session-synthetic', profile);
}

function makeCluster(overrides: Partial<ClusterSummaryDto> = {}): ClusterSummaryDto {
  return {
    id: CLUSTER_ID,
    name: 'prod-eks',
    kind: 'kubernetes',
    auth_mode: 'kubeconfig',
    connection_mode: 'direct',
    api_endpoint: 'https://k8s.example.com:6443',
    has_credentials: true,
    status: 'healthy',
    checked_at: '2026-12-10T00:00:00Z',
    last_error: null,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-10T00:00:00Z',
    ...overrides,
  };
}

function makeIncident(overrides: Partial<IncidentDto> = {}): IncidentDto {
  return {
    id: INCIDENT_ID,
    workspace_id: WS_ID,
    rule_id: 'rule-1',
    node_id: 'node-1',
    fingerprint: 'fp-disk-99',
    severity: 'critical',
    status: 'open',
    title: 'Node Disk Saturation',
    summary: 'disk_pct > 95%',
    acknowledged_by: null,
    opened_at: '2026-12-10T10:00:00Z',
    resolved_at: null,
    ...overrides,
  };
}

function makeCompletedRca(overrides: Partial<IncidentRcaReportDto> = {}): IncidentRcaReportDto {
  return {
    id: 'rca-report-1',
    workspace_id: WS_ID,
    incident_id: INCIDENT_ID,
    status: RCA_STATUS.COMPLETED,
    engine: RCA_ENGINE.LLM,
    root_cause_summary: 'Container log rotation stalled on /var/log/pods.',
    timeline_json: [],
    evidence_json: {
      signals: ['Disk usage exceeded 95% on /var/lib/containerd'],
    },
    remediation_steps: ['Inspect df -h and prune exited containers safely.'],
    error_message: null,
    locked_until: null,
    requested_by: USER_ADMIN,
    created_at: '2026-12-10T10:01:00Z',
    completed_at: '2026-12-10T10:01:08Z',
    ...overrides,
  };
}

describe('Stage 6 Track 1 Wave 1C — Security Hardening UI (SEC-P1-4 & SEC-P2-4)', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    localStorage.clear();
    sessionStorage.clear();
    document.body.innerHTML = '';
    seedAuth('team_four_eyes');
  });

  afterEach(() => {
    vi.restoreAllMocks();
    document.body.innerHTML = '';
  });

  it('Class 1 & 2 (SEC-P1-4 API Keys): binds max_role & sorted allowed_cidrs into canonical payload, formats approval labels, distinguishes tampered digests, and wires Step-Up/4-Eyes headers', async () => {
    expect(ACTION_APIKEY_CREATE).toBe('apikey.create');
    expect(formatApprovalActionLabel(ACTION_APIKEY_CREATE)).toBe('Create API Key');
    expect(formatApprovalActionLabel(ACTION_AGENT_TOKEN_ISSUE)).toBe('Issue Agent Token');

    expect(buildApiKeyCreateApprovalPayload('  ci-deploy-ro  ', '2027-02-01T12:00:00Z')).toEqual({
      label: 'ci-deploy-ro',
      expires_at: '2027-02-01T12:00:00+00:00',
      max_role: null,
      allowed_cidrs: null,
    });
    expect(buildApiKeyCreateApprovalPayload('  ci-deploy-ro  ', null)).toEqual({
      label: 'ci-deploy-ro',
      expires_at: null,
      max_role: null,
      allowed_cidrs: null,
    });

    const restrictedPayload = buildApiKeyCreateApprovalPayload(
      '  ci-deploy-ro  ',
      '2027-02-01T12:00:00Z',
      '  Viewer  ',
      [' 10.0.1.5/32 ', '10.0.0.0/24', '10.0.1.5/32', '   '],
    );
    expect(restrictedPayload).toEqual({
      label: 'ci-deploy-ro',
      expires_at: '2027-02-01T12:00:00+00:00',
      max_role: 'viewer',
      allowed_cidrs: ['10.0.0.0/24', '10.0.1.5/32'],
    });
    expect(canonicalJsonStringify(restrictedPayload)).toBe(
      '{"allowed_cidrs":["10.0.0.0/24","10.0.1.5/32"],"expires_at":"2027-02-01T12:00:00+00:00","label":"ci-deploy-ro","max_role":"viewer"}',
    );
    expect(
      buildApiKeyCreateApprovalPayload('  ci-deploy-ro  ', null, '   ', ['   ']),
    ).toEqual({
      label: 'ci-deploy-ro',
      expires_at: null,
      max_role: null,
      allowed_cidrs: null,
    });

    // Class 2 adversarial: restricted viewer+CIDR approval hash must differ from unrestricted payload hash
    const unrestrictedPayload = buildApiKeyCreateApprovalPayload(
      'ci-deploy-ro',
      '2027-02-01T12:00:00Z',
      null,
      null,
    );
    const restrictedSha = await computeCanonicalSha256Hex(restrictedPayload);
    const unrestrictedSha = await computeCanonicalSha256Hex(unrestrictedPayload);
    expect(restrictedSha).toBeTruthy();
    expect(unrestrictedSha).toBeTruthy();
    expect(restrictedSha).not.toBe(unrestrictedSha);

    const app = useAppStore();
    const stepUpSpy = vi
      .spyOn(app, 'requestStepUp')
      .mockResolvedValueOnce('stepup-apikey-create-1');

    const createdDto = {
      id: 'ak-1',
      label: 'ci-deploy-ro',
      api_key: ['k8s', 'synthetic', 'value'].join('_'),
      workspace_id: WS_ID,
      expires_at: '2027-02-01T12:00:00+00:00',
      created_at: '2026-12-10T10:00:00Z',
    };

    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(
        jsonRes(
          {
            error: {
              code: 'STEP_UP_REQUIRED',
              message: 'Fresh Step-Up TOTP required',
              request_id: 'r-su-ak',
            },
          },
          403,
        ),
      )
      .mockResolvedValueOnce(jsonRes({ data: createdDto, meta: { request_id: 'r-ak-1' } }, 201))
      .mockResolvedValueOnce(jsonRes({ data: createdDto, meta: { request_id: 'r-ak-2' } }, 201));

    const firstRes = await createApiKey(
      { label: '  ci-deploy-ro  ', expires_at: '2027-02-01T12:00:00Z' },
      { approvalRequestId: APPROVAL_ID },
    );
    expect(firstRes.data.id).toBe('ak-1');
    expect(stepUpSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        action: 'apikey.create',
        targetId: 'ci-deploy-ro',
      }),
    );

    const retryHeaders = fetchMock.mock.calls[1]?.[1]?.headers as Headers;
    expect(retryHeaders.get('X-Step-Up-Token')).toBe('stepup-apikey-create-1');
    expect(retryHeaders.get('X-Approval-Request-Id')).toBe(APPROVAL_ID);

    await createApiKey(
      {
        label: 'direct-stepup-key',
        max_role: 'viewer',
        allowed_cidrs: [' 10.0.1.5/32 ', '10.0.0.0/24', '10.0.1.5/32'],
      },
      { stepUpToken: 'preverified-su-tok', approvalRequestId: APPROVAL_ID },
    );
    const directHeaders = fetchMock.mock.calls[2]?.[1]?.headers as Headers;
    expect(directHeaders.get('X-Step-Up-Token')).toBe('preverified-su-tok');
    expect(directHeaders.get('X-Approval-Request-Id')).toBe(APPROVAL_ID);
    expect(JSON.parse(String(fetchMock.mock.calls[2]?.[1]?.body ?? '{}'))).toEqual({
      label: 'direct-stepup-key',
      max_role: 'viewer',
      allowed_cidrs: ['10.0.0.0/24', '10.0.1.5/32'],
    });
  });

  it('Class 1 & 2 (SEC-P1-4 RbacAccessTab): renders FourEyesApprovalBar in Team mode, sends X-Approval-Request-Id, reveals on 403 APPROVAL_REQUIRED, and hides/direct-submits in Solo DevOps mode', async () => {
    const createCalls: { headers: Headers; body: Record<string, unknown> }[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);
      if (url.includes('/api/v1/approvals') && method === 'GET') {
        return jsonRes({
          data: [
            {
              id: APPROVAL_ID,
              workspace_id: WS_ID,
              action_kind: 'apikey.create',
              target_id: 'prod-ci-key',
              payload_sha256: '',
              requested_by: 'u-other',
              approved_by: 'u-peer-admin',
              status: 'approved',
              reason: 'Approved CI key',
              created_at: '2026-12-10T09:50:00Z',
              decided_at: '2026-12-10T09:55:00Z',
              expires_at: '2099-01-01T00:00:00Z',
            },
          ],
          meta: { request_id: 'r-apr-list' },
        });
      }
      if (url.includes('/api/v1/auth/api-keys') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        createCalls.push({ headers, body });
        return jsonRes(
          {
            data: {
              id: 'ak-team-1',
              label: String(body.label ?? ''),
              api_key: ['k8s', 'team', 'issued'].join('_'),
              workspace_id: WS_ID,
              expires_at: '2027-03-01T00:00:00Z',
              created_at: '2026-12-10T10:00:00Z',
            },
            meta: { request_id: 'r-ak-team' },
          },
          201,
        );
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    // Team 4-Eyes mode: FourEyesApprovalBar renders and binds approved ticket
    const teamWrap = mount(RbacAccessTab, {
      props: {
        members: [],
        telegramMembers: [],
        apiKeys: [],
        loading: false,
        error: null,
        requireFourEyes: true,
      },
      global: { plugins: [ui] },
    });
    const toggleBtn = teamWrap.findAll('button').find((b) => b.text().trim() === 'Create API Key');
    await toggleBtn?.trigger('click');
    await flushPromises();

    expect(teamWrap.find('[data-testid="four-eyes-approval-bar"]').exists()).toBe(true);
    await teamWrap.find('[data-testid="create-api-key-label-input"]').setValue('prod-ci-key');
    await flushPromises();

    expect(teamWrap.findComponent(FourEyesApprovalBar).props('payload')).toEqual({
      label: 'prod-ci-key',
      expires_at: null,
      max_role: null,
      allowed_cidrs: null,
    });

    await teamWrap.find('[data-testid="create-api-key-form"]').trigger('submit');
    await flushPromises();

    expect(createCalls).toHaveLength(1);
    expect(createCalls[0]?.body).toEqual({ label: 'prod-ci-key' });
    expect(createCalls[0]?.headers.get('X-Approval-Request-Id')).toBe(APPROVAL_ID);
    expect(teamWrap.text()).toContain('New API Key Issued');
    expect(teamWrap.find('[data-testid="create-api-key-form"]').exists()).toBe(false);
    teamWrap.unmount();

    // Solo DevOps mode: FourEyesApprovalBar is hidden and submits directly without approval header
    seedAuth('solo_devops');
    const soloWrap = mount(RbacAccessTab, {
      props: {
        members: [],
        telegramMembers: [],
        apiKeys: [],
        loading: false,
        error: null,
        requireFourEyes: true,
      },
      global: { plugins: [ui] },
    });
    const soloToggle = soloWrap.findAll('button').find((b) => b.text().trim() === 'Create API Key');
    await soloToggle?.trigger('click');
    await flushPromises();

    expect(soloWrap.find('[data-testid="four-eyes-approval-bar"]').exists()).toBe(false);
    await soloWrap.find('[data-testid="create-api-key-label-input"]').setValue('solo-ci-key');
    await soloWrap.find('[data-testid="create-api-key-form"]').trigger('submit');
    await flushPromises();

    expect(createCalls).toHaveLength(2);
    expect(createCalls[1]?.headers.get('X-Approval-Request-Id')).toBeNull();
    soloWrap.unmount();

    // Class 2 adversarial: server rejects with 403 APPROVAL_REQUIRED even when requireFourEyes prop started false
    seedAuth('team_four_eyes');
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.includes('/api/v1/auth/api-keys') && method === 'POST') {
        return jsonRes(
          {
            error: {
              code: 'APPROVAL_REQUIRED',
              message: '4-Eyes approval X-Approval-Request-Id required for apikey.create',
              request_id: 'r-403-fe',
            },
          },
          403,
        );
      }
      return jsonRes({ data: [], meta: { request_id: 'r-empty' } });
    });

    const fallbackWrap = mount(RbacAccessTab, {
      props: {
        members: [],
        telegramMembers: [],
        apiKeys: [],
        loading: false,
        error: null,
        requireFourEyes: false,
      },
      global: { plugins: [ui] },
    });
    const fbToggle = fallbackWrap.findAll('button').find((b) => b.text().trim() === 'Create API Key');
    await fbToggle?.trigger('click');
    await nextTick();
    expect(fallbackWrap.find('[data-testid="four-eyes-approval-bar"]').exists()).toBe(false);

    await fallbackWrap.find('[data-testid="create-api-key-label-input"]').setValue('team-gated-key');
    await fallbackWrap.find('[data-testid="create-api-key-form"]').trigger('submit');
    await flushPromises();

    expect(fallbackWrap.find('[role="alert"]').text()).toContain('4-Eyes approval');
    expect(fallbackWrap.find('[data-testid="four-eyes-approval-bar"]').exists()).toBe(true);
    expect(
      (fallbackWrap.find('[data-testid="create-api-key-label-input"]').element as HTMLInputElement)
        .value,
    ).toBe('team-gated-key');

    // Closing and re-opening Create API Key form clears approval state & dynamic 4-Eyes flag
    await fbToggle?.trigger('click');
    await nextTick();
    expect(fallbackWrap.find('[data-testid="create-api-key-form"]').exists()).toBe(false);
    await fbToggle?.trigger('click');
    await nextTick();
    expect(fallbackWrap.find('[data-testid="four-eyes-approval-bar"]').exists()).toBe(false);

    // Switching workspace wipes draft keyLabel and closes form
    await fallbackWrap.find('[data-testid="create-api-key-label-input"]').setValue('ws-a-draft-key');
    await nextTick();
    useAuthStore().setWorkspaceId(WS_ID_B);
    await nextTick();
    expect(fallbackWrap.find('[data-testid="create-api-key-form"]').exists()).toBe(false);
    await fbToggle?.trigger('click');
    await nextTick();
    expect(
      (fallbackWrap.find('[data-testid="create-api-key-label-input"]').element as HTMLInputElement)
        .value,
    ).toBe('');
    fallbackWrap.unmount();
  });

  it('Class 1 (SEC-P1-4 Agent Token API): builds canonical payload, normalizes lowercase target, and wires Step-Up + 4-Eyes headers', async () => {
    expect(ACTION_AGENT_TOKEN_ISSUE).toBe('agent.token.issue');
    expect(
      buildAgentTokenIssueApprovalPayload({
        hostname: '  Edge-Node-01.LAN  ',
        runtime_kind: 'kubernetes',
        cluster_id: CLUSTER_ID,
      }),
    ).toEqual({
      hostname: 'edge-node-01.lan',
      runtime_kind: 'kubernetes',
      cluster_id: CLUSTER_ID,
    });
    expect(
      buildAgentTokenIssueApprovalPayload({
        hostname: 'bare-01',
        runtime_kind: 'bare_metal',
      }),
    ).toEqual({
      hostname: 'bare-01',
      runtime_kind: 'bare_metal',
      cluster_id: null,
    });

    const app = useAppStore();
    const stepUpSpy = vi
      .spyOn(app, 'requestStepUp')
      .mockResolvedValueOnce('stepup-agent-issue-1');

    const issuedDto = {
      node_id: 'node-new-1',
      workspace_id: WS_ID,
      hostname: 'edge-node-01.lan',
      runtime_kind: 'kubernetes' as const,
      cluster_id: CLUSTER_ID,
      token: 'agent-synthetic-tok',
      enroll_snippet: 'CONTROL_PLANE_URL=wss://cp.example.com AGENT_AUTH_TOKEN=agent-synthetic-tok',
      created_at: '2026-12-10T10:00:00Z',
    };

    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(
        jsonRes(
          {
            error: {
              code: 'STEP_UP_REQUIRED',
              message: 'Fresh Step-Up TOTP required',
              request_id: 'r-su-agent',
            },
          },
          403,
        ),
      )
      .mockResolvedValueOnce(jsonRes({ data: issuedDto, meta: { request_id: 'r-ag-1' } }, 201))
      .mockResolvedValueOnce(jsonRes({ data: issuedDto, meta: { request_id: 'r-ag-2' } }, 201));

    const res = await issueAgentToken(
      {
        hostname: '  Edge-Node-01.LAN  ',
        runtime_kind: 'kubernetes',
        cluster_id: `  ${CLUSTER_ID}  `,
      },
      { approvalRequestId: APPROVAL_ID },
    );
    expect(res.data.node_id).toBe('node-new-1');
    expect(stepUpSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        action: 'agent.token.issue',
        targetId: 'edge-node-01.lan',
      }),
    );

    const retryHeaders = fetchMock.mock.calls[1]?.[1]?.headers as Headers;
    expect(retryHeaders.get('X-Step-Up-Token')).toBe('stepup-agent-issue-1');
    expect(retryHeaders.get('X-Approval-Request-Id')).toBe(APPROVAL_ID);
    expect(JSON.parse(String(fetchMock.mock.calls[1]?.[1]?.body ?? '{}'))).toEqual({
      hostname: 'Edge-Node-01.LAN',
      runtime_kind: 'kubernetes',
      cluster_id: CLUSTER_ID,
    });

    await issueAgentToken({
      hostname: 'bare-01',
      runtime_kind: 'bare_metal',
      cluster_id: '   ',
    });
    expect(JSON.parse(String(fetchMock.mock.calls[2]?.[1]?.body ?? '{}'))).toEqual({
      hostname: 'bare-01',
      runtime_kind: 'bare_metal',
      cluster_id: null,
    });
  });

  it('Class 1 & 2 (SEC-P1-4 EnrollAgentModal & HostsView): wires FourEyesApprovalBar from HostsView, guides Admin to Rotate Token on 409 CONFLICT, and preserves draft on clusters prop refresh', async () => {
    const enrollCalls: { headers: Headers; body: Record<string, unknown> }[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);
      if (url.includes('/api/v1/settings')) {
        return jsonRes({
          data: {
            workspace_id: WS_ID,
            name: 'Prod Ops',
            x25519_public_key: null,
            webhook_url: null,
            webhook_secret_masked: null,
            telegram_bot_token_masked: null,
            telegram_chat_id: null,
            require_four_eyes: true,
            governance_mode: 'team_four_eyes',
            retention: { raw_metrics_days: 7, metrics_1m_days: 90, audit_events_days: 365 },
          },
          meta: { request_id: 'r-set' },
        });
      }
      if (url.includes('/api/v1/approvals') && method === 'GET') {
        return jsonRes({ data: [], meta: { request_id: 'r-apr' } });
      }
      if (url.includes('/api/v1/agents/tokens') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        enrollCalls.push({ headers, body });
        if (body.hostname === 'existing-host.lan') {
          return jsonRes(
            {
              error: {
                code: 'CONFLICT',
                message: 'Host existing-host.lan is already enrolled',
                request_id: 'r-409',
              },
            },
            409,
          );
        }
        return jsonRes(
          {
            data: {
              node_id: 'node-ok',
              workspace_id: WS_ID,
              hostname: String(body.hostname ?? ''),
              runtime_kind: 'bare_metal',
              cluster_id: null,
              token: 'tok-issued-ok',
              enroll_snippet: 'AGENT_AUTH_TOKEN=tok-issued-ok ./deploy-agent.sh',
              created_at: '2026-12-10T10:00:00Z',
            },
            meta: { request_id: 'r-ok' },
          },
          201,
        );
      }
      return jsonRes({ data: [], meta: { request_id: 'r-empty' } });
    });

    // Verify HostsView passes requireFourEyes into EnrollAgentModal and aligns 4-Eyes bypass with auth.canBypassFourEyes
    const router = createAppRouter(createMemoryHistory());
    await router.push('/hosts?enroll=1');
    await router.isReady();
    const hostsWrap = mount(HostsView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();

    const modalComp = hostsWrap.findComponent(EnrollAgentModal);
    expect(modalComp.exists()).toBe(true);
    expect(modalComp.props('requireFourEyes')).toBe(true);
    // Switch to Legacy Bearer mode to inspect 4-Eyes bar wiring
    document.body.querySelector<HTMLButtonElement>('[data-testid="enroll-mode-legacy"]')?.click();
    await nextTick();
    expect(modalComp.findComponent(FourEyesApprovalBar).props('allowSoloBypass')).toBe(false);
    expect(document.body.querySelector('[data-testid="four-eyes-approval-bar"]')).not.toBeNull();
    hostsWrap.unmount();

    // Direct modal test: 409 CONFLICT shows Rotate Token guidance and preserves draft across clusters prop update
    const modalWrap = mount(EnrollAgentModal, {
      props: {
        open: true,
        clusters: [makeCluster()],
        requireFourEyes: true,
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    document.body.querySelector<HTMLButtonElement>('[data-testid="enroll-mode-legacy"]')?.click();
    await nextTick();

    const hostInput = document.body.querySelector<HTMLInputElement>(
      '[data-testid="enroll-hostname-input"]',
    );
    expect(hostInput).not.toBeNull();
    if (hostInput) {
      hostInput.value = 'existing-host.lan';
      hostInput.dispatchEvent(new Event('input'));
    }
    await nextTick();

    // Updating parent clusters array reference must NOT reset user's typed hostname
    await modalWrap.setProps({ clusters: [makeCluster({ name: 'prod-eks-refreshed' })] });
    await nextTick();
    expect(hostInput?.value).toBe('existing-host.lan');

    // Attach approval ticket via manual override input and submit duplicate host -> 409 CONFLICT
    const aprInput = document.body.querySelector<HTMLInputElement>(
      '[data-testid="enroll-approval-id-input"]',
    );
    expect(aprInput).not.toBeNull();
    if (aprInput) {
      aprInput.value = APPROVAL_ID;
      aprInput.dispatchEvent(new Event('input'));
    }
    await nextTick();

    document.body
      .querySelector('.enroll-form')
      ?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();

    expect(enrollCalls).toHaveLength(1);
    expect(enrollCalls[0]?.headers.get('X-Approval-Request-Id')).toBe(APPROVAL_ID);
    const conflictBanner = document.body.querySelector('[data-testid="enroll-conflict-alert"]');
    expect(conflictBanner).not.toBeNull();
    expect(conflictBanner?.getAttribute('role')).toBe('alert');
    expect(conflictBanner?.textContent).toContain('Rotate Token');
    expect(conflictBanner?.textContent).toContain('existing-host.lan');
    // Preserves hostname so user sees which host conflicted
    expect(hostInput?.value).toBe('existing-host.lan');
    modalWrap.unmount();

    // Solo DevOps mode: hides FourEyesApprovalBar and direct-submits without X-Approval-Request-Id
    seedAuth('solo_devops');
    const soloModal = mount(EnrollAgentModal, {
      props: {
        open: true,
        clusters: [],
        requireFourEyes: true,
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    document.body.querySelector<HTMLButtonElement>('[data-testid="enroll-mode-legacy"]')?.click();
    await nextTick();
    expect(document.body.querySelector('[data-testid="four-eyes-approval-bar"]')).toBeNull();
    const soloInput = document.body.querySelector<HTMLInputElement>(
      '[data-testid="enroll-hostname-input"]',
    );
    if (soloInput) {
      soloInput.value = 'solo-edge-01.lan';
      soloInput.dispatchEvent(new Event('input'));
    }
    await nextTick();
    document.body
      .querySelector('.enroll-form')
      ?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    expect(enrollCalls).toHaveLength(2);
    expect(enrollCalls[1]?.headers.get('X-Approval-Request-Id')).toBeNull();
    expect(document.body.querySelector('.issued-box')?.textContent).toContain('solo-edge-01.lan');
    soloModal.unmount();
  });

  it('Class 3 (Concurrency & Cleanup): locks rapid double-submit and aborts/wipes state on unmount for both RbacAccessTab and EnrollAgentModal', async () => {
    seedAuth('solo_devops');
    let keyPosts = 0;
    let keySignal: AbortSignal | undefined;
    let agentPosts = 0;
    let agentSignal: AbortSignal | undefined;

    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = String(input);
      if (url.includes('/api/v1/auth/api-keys')) {
        keyPosts += 1;
        keySignal = init?.signal ?? undefined;
        return new Promise<Response>(() => {});
      }
      if (url.includes('/api/v1/agents/tokens')) {
        agentPosts += 1;
        agentSignal = init?.signal ?? undefined;
        return new Promise<Response>(() => {});
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-x' } }));
    });

    // Double-submit + unmount abort on RbacAccessTab
    const rbacWrap = mount(RbacAccessTab, {
      props: {
        members: [],
        telegramMembers: [],
        apiKeys: [],
        loading: false,
        error: null,
        requireFourEyes: false,
      },
      global: { plugins: [ui] },
    });
    const toggleBtn = rbacWrap.findAll('button').find((b) => b.text().trim() === 'Create API Key');
    await toggleBtn?.trigger('click');
    await rbacWrap.find('[data-testid="create-api-key-label-input"]').setValue('burst-key');
    await rbacWrap.find('[data-testid="create-api-key-form"]').trigger('submit');
    await rbacWrap.find('[data-testid="create-api-key-form"]').trigger('submit');
    expect(keyPosts).toBe(1);
    expect(keySignal?.aborted).toBe(false);
    rbacWrap.unmount();
    expect(keySignal?.aborted).toBe(true);

    // Double-submit + in-flight close lock + unmount abort on EnrollAgentModal
    const enrollWrap = mount(EnrollAgentModal, {
      props: { open: true, clusters: [], requireFourEyes: false },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[data-testid="enroll-mode-legacy"]')?.click();
    await nextTick();
    const hostInput = document.body.querySelector<HTMLInputElement>(
      '[data-testid="enroll-hostname-input"]',
    );
    if (hostInput) {
      hostInput.value = 'burst-host.lan';
      hostInput.dispatchEvent(new Event('input'));
    }
    await nextTick();
    const form = document.body.querySelector('.enroll-form');
    form?.dispatchEvent(new Event('submit', { cancelable: true }));
    await nextTick();
    const headerCloseBtn = document.body.querySelector<HTMLButtonElement>(
      '.enroll-dialog header button[aria-label="Close modal"]',
    );
    expect(headerCloseBtn?.disabled).toBe(true);
    headerCloseBtn?.click();
    expect(enrollWrap.emitted('close')).toBeUndefined();
    form?.dispatchEvent(new Event('submit', { cancelable: true }));
    expect(agentPosts).toBe(1);
    expect(agentSignal?.aborted).toBe(false);
    enrollWrap.unmount();
    expect(agentSignal?.aborted).toBe(true);
  });

  it('Class 1 & 2 (SEC-P2-4 IncidentRcaPanel): renders untrusted-telemetry disclaimer for LLM and deterministic reports and safely escapes XSS telemetry without v-html', async () => {
    const xssPayload = '<img src=x onerror="window.__rca_xss=1"><script>window.__rca_xss=2</script>';
    const llmReport = makeCompletedRca({
      engine: RCA_ENGINE.LLM,
      root_cause_summary: `Untrusted host banner: ${xssPayload}`,
      remediation_steps: [`Verify unit status without executing ${xssPayload}`],
    });
    const deterministicReport = makeCompletedRca({
      engine: RCA_ENGINE.DETERMINISTIC,
      root_cause_summary: 'Deterministic disk saturation correlation.',
    });

    vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(jsonRes({ data: llmReport, meta: { request_id: 'r-llm' } }))
      .mockResolvedValueOnce(jsonRes({ data: deterministicReport, meta: { request_id: 'r-det' } }));

    // LLM report: renders role="note", exact copy, LLM emphasis class, and escapes XSS payload
    const llmWrap = mount(IncidentRcaPanel, {
      props: { incident: makeIncident(), isOperatorOrHigher: true },
      global: { plugins: [ui] },
    });
    await flushPromises();

    const llmNotice = llmWrap.find('[data-testid="rca-untrusted-telemetry-notice"]');
    expect(llmNotice.exists()).toBe(true);
    expect(llmNotice.attributes('role')).toBe('note');
    expect(llmNotice.classes()).toContain('is-llm');
    expect(llmNotice.text()).toContain(EXPECTED_RCA_NOTICE);

    // XSS payload must be escaped as literal text, zero injected <script> or <img> elements
    expect(llmWrap.element.querySelector('script')).toBeNull();
    expect(llmWrap.element.querySelector('img')).toBeNull();
    expect(llmWrap.text()).toContain('<img src=x onerror=');
    llmWrap.unmount();

    // Deterministic report: still displays role="note" disclaimer cleanly with calm deterministic styling
    const detWrap = mount(IncidentRcaPanel, {
      props: { incident: makeIncident({ id: 'inc-det-2' }), isOperatorOrHigher: false },
      global: { plugins: [ui] },
    });
    await flushPromises();

    const detNotice = detWrap.find('[data-testid="rca-untrusted-telemetry-notice"]');
    expect(detNotice.exists()).toBe(true);
    expect(detNotice.attributes('role')).toBe('note');
    expect(detNotice.classes()).toContain('is-deterministic');
    expect(detNotice.text()).toContain(EXPECTED_RCA_NOTICE);
    detWrap.unmount();
  });
});
