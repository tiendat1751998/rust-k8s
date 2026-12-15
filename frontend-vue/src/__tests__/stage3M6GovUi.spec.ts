import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { nextTick } from 'vue';
import ui from '@nuxt/ui/vue-plugin';
import type { IncidentDto } from '@/api/alerts';
import { canonicalJsonStringify } from '@/api/approvals';
import { ApiError } from '@/api/client';
import {
  ACTION_GITOPS_DELETE_WEBHOOK,
  bindTelegramMember,
  buildGitOpsDeleteWebhookApprovalPayload,
  buildGitopsCurlSnippet,
  buildGitopsIngestPath,
  buildGitopsIngestUrl,
  buildGitopsSyncApprovalHelper,
  buildTelegramBindApprovalHelper,
  buildTelegramBindApprovalPayload,
  createGitOpsWebhook,
  deleteGitOpsWebhook,
  executeGitOpsWebhook,
  getIncidentRca,
  listGitOpsWebhooks,
  listTelegramMembers,
  triggerIncidentRca,
  validateSha256Hex,
  validateTelegramUserId,
  type GitopsWebhookDto,
  type IncidentRcaReportDto,
  type TelegramMemberDto,
} from '@/api/m6Gov';
import IncidentRcaPanel from '@/components/alerts/IncidentRcaPanel.vue';
import CreateGitOpsWebhookModal from '@/components/automation/CreateGitOpsWebhookModal.vue';
import GitOpsWebhooksTab from '@/components/automation/GitOpsWebhooksTab.vue';
import BindTelegramUidModal from '@/components/settings/BindTelegramUidModal.vue';
import ChannelsTab from '@/components/settings/ChannelsTab.vue';
import AlertsView from '@/views/AlertsView.vue';
import AutomationView from '@/views/AutomationView.vue';
import SettingsView from '@/views/SettingsView.vue';
import { createAppRouter } from '@/router';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';

const WS_A = '11111111-2222-4333-8444-555555555555';
const USER_ADMIN = 'aaaa1111-2222-4333-8444-555555555555';
const USER_OTHER = 'bbbb1111-2222-4333-8444-555555555555';
const INC_1 = 'cccc1111-2222-4333-8444-555555555555';
const WH_1 = 'dddd1111-2222-4333-8444-555555555555';
const TARGET_PB = 'eeee1111-2222-4333-8444-555555555555';
const APPROVAL_1 = '01935a7b-4f10-7000-8000-000000000077';
const SHA_64 = 'a'.repeat(64);

function jsonRes(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function seedAdminAuth() {
  const auth = useAuthStore();
  auth.setSession('tok-admin', {
    id: USER_ADMIN,
    email: 'admin@local',
    display_name: 'Admin',
    role: 'admin',
    workspace_id: WS_A,
    totp_enabled: true,
    workspaces: [{ id: WS_A, name: 'Prod', role: 'admin' }],
  });
}

describe('Stage 3 M6-C Governance API Client (m6Gov.ts)', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    localStorage.clear();
    sessionStorage.clear();
    seedAdminAuth();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('validates positive Telegram user IDs and 64-char SHA-256 hex digests', () => {
    expect(validateTelegramUserId('')).toEqual({ ok: true, value: null, error: null });
    expect(validateTelegramUserId('   ')).toEqual({ ok: true, value: null, error: null });
    expect(validateTelegramUserId('123456789')).toEqual({
      ok: true,
      value: 123456789,
      error: null,
    });
    expect(validateTelegramUserId('0').ok).toBe(false);
    expect(validateTelegramUserId('-42').ok).toBe(false);
    expect(validateTelegramUserId('12.5').ok).toBe(false);
    expect(validateTelegramUserId('not-a-uid').ok).toBe(false);

    expect(validateSha256Hex('A'.repeat(64))).toEqual({
      ok: true,
      value: 'a'.repeat(64),
      error: null,
    });
    expect(validateSha256Hex('deadbeef').ok).toBe(false);
    expect(validateSha256Hex('z'.repeat(64)).ok).toBe(false);
  });

  it('builds canonical ingest paths, curl HMAC examples, and 4-Eyes approval payloads', () => {
    expect(buildGitopsIngestPath(WS_A, WH_1)).toBe(
      `/api/v1/automation/gitops/webhooks/${WS_A}/${WH_1}/ingest`,
    );
    expect(buildGitopsIngestUrl('https://cp.example.com/', WS_A, WH_1)).toBe(
      `https://cp.example.com/api/v1/automation/gitops/webhooks/${WS_A}/${WH_1}/ingest`,
    );

    const snippet = buildGitopsCurlSnippet(
      'https://cp.example.com',
      WS_A,
      WH_1,
      'sec_live_123',
    );
    expect(snippet).toContain('X-Hub-Signature-256: sha256=');
    expect(snippet).toContain('openssl dgst -sha256 -hmac');
    expect(snippet).toContain(`/api/v1/automation/gitops/webhooks/${WS_A}/${WH_1}/ingest`);

    expect(buildTelegramBindApprovalPayload(USER_OTHER, 99887766)).toEqual({
      user_id: USER_OTHER,
      telegram_user_id: 99887766,
    });
    const tgHelper = buildTelegramBindApprovalHelper(USER_OTHER, 99887766);
    expect(tgHelper).toEqual({
      action_kind: 'member.bind_telegram',
      target_id: USER_OTHER,
      canonical_json: JSON.stringify({
        telegram_user_id: 99887766,
        user_id: USER_OTHER,
      }),
    });

    const syncHelper = buildGitopsSyncApprovalHelper(WH_1, 'B'.repeat(64));
    expect(syncHelper).toEqual({
      action_kind: 'gitops.sync',
      target_id: WH_1,
      payload_sha256: 'b'.repeat(64),
    });
  });

  it('handles Incident RCA 404 cleanly as null while propagating server errors and triggering 202 jobs', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(
        jsonRes(
          { error: { code: 'NOT_FOUND', message: 'RCA report not found', request_id: 'r1' } },
          404,
        ),
      )
      .mockResolvedValueOnce(
        jsonRes(
          { error: { code: 'INTERNAL_ERROR', message: 'PG pool exhausted', request_id: 'r2' } },
          500,
        ),
      )
      .mockResolvedValueOnce(
        jsonRes(
          {
            data: {
              id: 'rca-1',
              workspace_id: WS_A,
              incident_id: INC_1,
              status: 'queued',
              engine: null,
              root_cause_summary: null,
              timeline_json: null,
              evidence_json: null,
              remediation_steps: null,
              error_message: null,
              locked_until: null,
              requested_by: USER_ADMIN,
              created_at: '2026-12-03T04:00:00Z',
              completed_at: null,
            } satisfies IncidentRcaReportDto,
            meta: { request_id: 'r3' },
          },
          202,
        ),
      );

    await expect(getIncidentRca(INC_1)).resolves.toBeNull();
    await expect(getIncidentRca(INC_1)).rejects.toBeInstanceOf(ApiError);

    const triggered = await triggerIncidentRca(INC_1);
    expect(triggered.data.status).toBe('queued');
    expect(fetchMock).toHaveBeenLastCalledWith(
      `/api/v1/incidents/${INC_1}/rca`,
      expect.objectContaining({ method: 'POST' }),
    );
  });

  it('enforces Step-Up binding and X-Approval-Request-Id for GitOps Webhooks and Telegram 4-Eyes Binding', async () => {
    const appStore = useAppStore();
    const stepUpSpy = vi
      .spyOn(appStore, 'requestStepUp')
      .mockResolvedValueOnce('stepup-tok-gitops')
      .mockResolvedValueOnce('stepup-tok-tg');

    const createdDto: GitopsWebhookDto = {
      id: WH_1,
      workspace_id: WS_A,
      name: 'prod-deploy-hook',
      target_kind: 'playbook',
      target_id: TARGET_PB,
      require_approval: true,
      is_enabled: true,
      created_by: USER_ADMIN,
      last_delivery_at: null,
      last_status: null,
      last_error: null,
      created_at: '2026-12-03T04:00:00Z',
      updated_at: '2026-12-03T04:00:00Z',
      webhook_secret: 'whsec_onetime_secret',
    };

    const tgMember: TelegramMemberDto = {
      user_id: USER_OTHER,
      email: 'ops2@local',
      display_name: 'Ops Two',
      role: 'admin',
      is_active: true,
      telegram_user_id: 555666777,
      created_at: '2026-12-01T00:00:00Z',
    };

    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(jsonRes({ data: [createdDto], meta: { request_id: 'r-list-wh' } }))
      .mockResolvedValueOnce(
        jsonRes(
          {
            error: {
              code: 'STEP_UP_REQUIRED',
              message: 'Fresh MFA step-up required',
              request_id: 'r-su-1',
            },
          },
          403,
        ),
      )
      .mockResolvedValueOnce(jsonRes({ data: createdDto, meta: { request_id: 'r-create-wh' } }, 201))
      .mockResolvedValueOnce(
        jsonRes({
          data: {
            webhook_id: WH_1,
            workspace_id: WS_A,
            status: 'executed',
            target_kind: 'playbook',
            target_id: TARGET_PB,
            approval_request_id: APPROVAL_1,
          },
          meta: { request_id: 'r-exec-wh' },
        }),
      )
      .mockResolvedValueOnce(jsonRes({ data: { deleted: true, id: WH_1 }, meta: { request_id: 'r-del' } }))
      .mockResolvedValueOnce(jsonRes({ data: [tgMember], meta: { request_id: 'r-list-tg' } }))
      .mockResolvedValueOnce(
        jsonRes(
          {
            error: {
              code: 'STEP_UP_REQUIRED',
              message: 'Fresh MFA step-up required',
              request_id: 'r-su-2',
            },
          },
          403,
        ),
      )
      .mockResolvedValueOnce(jsonRes({ data: tgMember, meta: { request_id: 'r-bind-tg' } }));

    const listedWh = await listGitOpsWebhooks();
    expect(listedWh.data).toHaveLength(1);

    const created = await createGitOpsWebhook({
      name: 'prod-deploy-hook',
      target_kind: 'playbook',
      target_id: TARGET_PB,
      require_approval: true,
      is_enabled: true,
    });
    expect(created.data.webhook_secret).toBe('whsec_onetime_secret');
    expect(stepUpSpy).toHaveBeenNthCalledWith(
      1,
      expect.objectContaining({
        action: 'gitops.create_webhook',
        targetId: 'prod-deploy-hook',
      }),
    );

    const executed = await executeGitOpsWebhook(WH_1, SHA_64.toUpperCase(), APPROVAL_1);
    expect(executed.data.status).toBe('executed');
    const execHeaders = fetchMock.mock.calls[3]?.[1]?.headers as Headers;
    expect(execHeaders.get('X-Approval-Request-Id')).toBe(APPROVAL_1);
    expect(fetchMock.mock.calls[3]?.[1]?.body).toBe(JSON.stringify({ payload_sha256: SHA_64 }));

    await deleteGitOpsWebhook(WH_1);
    expect(fetchMock.mock.calls[4]?.[0]).toBe(`/api/v1/automation/gitops/webhooks/${WH_1}`);

    const listedTg = await listTelegramMembers();
    expect(listedTg.data[0]?.telegram_user_id).toBe(555666777);

    const bound = await bindTelegramMember(USER_OTHER, 555666777, APPROVAL_1);
    expect(bound.data.telegram_user_id).toBe(555666777);
    expect(stepUpSpy).toHaveBeenNthCalledWith(
      2,
      expect.objectContaining({
        action: 'member.bind_telegram',
        targetId: USER_OTHER,
      }),
    );
    const bindHeaders = fetchMock.mock.calls[7]?.[1]?.headers as Headers;
    expect(bindHeaders.get('X-Approval-Request-Id')).toBe(APPROVAL_1);
    expect(bindHeaders.get('X-Step-Up-Token')).toBe('stepup-tok-tg');
  });

  it('builds canonical gitops.delete_webhook 4-Eyes payload and enforces Step-Up + X-Approval-Request-Id on deleteGitOpsWebhook', async () => {
    expect(ACTION_GITOPS_DELETE_WEBHOOK).toBe('gitops.delete_webhook');
    const payload = buildGitOpsDeleteWebhookApprovalPayload({
      targetId: `  ${TARGET_PB}  `,
      targetKind: ' playbook ',
      webhookId: `  ${WH_1}  `,
    });
    expect(Object.keys(payload)).toEqual(['target_id', 'target_kind', 'webhook_id']);
    expect(canonicalJsonStringify(payload)).toBe(
      JSON.stringify({
        target_id: TARGET_PB,
        target_kind: 'playbook',
        webhook_id: WH_1,
      }),
    );

    const appStore = useAppStore();
    const stepUpSpy = vi.spyOn(appStore, 'requestStepUp').mockResolvedValueOnce('stepup-tok-del-wh');
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(
        jsonRes(
          {
            error: {
              code: 'STEP_UP_REQUIRED',
              message: 'Fresh MFA step-up required',
              request_id: 'r-su-del',
            },
          },
          403,
        ),
      )
      .mockResolvedValueOnce(
        jsonRes({ data: { deleted: true, id: WH_1 }, meta: { request_id: 'r-del-ok' } }),
      );

    const res = await deleteGitOpsWebhook(WH_1, APPROVAL_1);
    expect(res.data).toEqual({ deleted: true, id: WH_1 });
    expect(stepUpSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        action: ACTION_GITOPS_DELETE_WEBHOOK,
        targetId: WH_1,
        actionSummary: `Delete GitOps webhook "${WH_1}"`,
      }),
    );
    const retryHeaders = fetchMock.mock.calls[1]?.[1]?.headers as Headers;
    expect(retryHeaders.get('X-Step-Up-Token')).toBe('stepup-tok-del-wh');
    expect(retryHeaders.get('X-Approval-Request-Id')).toBe(APPROVAL_1);
  });
});

function makeIncident(overrides: Partial<IncidentDto> = {}): IncidentDto {
  return {
    id: INC_1,
    workspace_id: WS_A,
    rule_id: 'rule-1',
    node_id: 'node-1',
    fingerprint: 'fp-cpu-high-01',
    severity: 'critical',
    status: 'open',
    title: 'Edge Node CPU Saturation',
    summary: 'cpu_pct > 90% for 5m',
    acknowledged_by: null,
    opened_at: '2026-12-03T03:00:00Z',
    resolved_at: null,
    ...overrides,
  };
}

describe('Stage 3 M6-C IncidentRcaPanel & AlertsView UI v3', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    localStorage.clear();
    sessionStorage.clear();
    document.body.innerHTML = '';
    Object.defineProperty(window, 'innerWidth', { value: 1440, writable: true, configurable: true });
    seedAdminAuth();
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    document.body.innerHTML = '';
  });

  it('renders 4 RCA lifecycle states, blocks rapid double-trigger, aborts on incident switch/unmount, and highlights InStreamRedactor scrubbing', async () => {
    vi.useFakeTimers();
    const incident = makeIncident();
    let getCalls = 0;
    let postCalls = 0;
    let capturedAbortSignal: AbortSignal | undefined;

    const runningDto: IncidentRcaReportDto = {
      id: 'rca-run-1',
      workspace_id: WS_A,
      incident_id: INC_1,
      status: 'running',
      engine: null,
      root_cause_summary: null,
      timeline_json: null,
      evidence_json: null,
      remediation_steps: null,
      error_message: null,
      locked_until: null,
      requested_by: USER_ADMIN,
      created_at: '2026-12-03T03:05:00Z',
      completed_at: null,
    };

    const completedDto: IncidentRcaReportDto = {
      ...runningDto,
      status: 'completed',
      engine: 'llm',
      root_cause_summary: 'Worker container leaked connections after secret [REDACTED] rotation failure.',
      timeline_json: [
        { ts: '2026-12-03T02:58:00Z', kind: 'audit_event', action: 'config.updated', target_type: 'secret', target_id: 'sec_[REDACTED]' },
        { ts: '2026-12-03T02:59:30Z', kind: 'otel_error_span', service: 'ingress', span: 'POST /checkout', http_status: 502, duration_us: 142000 },
        { ts: '2026-12-03T03:00:00Z', kind: 'incident_opened', severity: 'critical', title: 'Edge Node CPU Saturation' },
      ],
      evidence_json: {
        signals: ['High node CPU saturation detected (peak 96.4%)', '3 error OTel spans observed in the 15m window'],
        metrics_samples: [{ recorded_at: '2026-12-03T02:59:00Z', cpu_pct: 96.4, load_1m: 6.2 }],
        otel_spans: [{ started_at: '2026-12-03T02:59:30Z', service_name: 'ingress', span_name: 'POST /checkout', status_code: 'error', http_status: 502, duration_us: 142000 }],
        audit_events: [{ occurred_at: '2026-12-03T02:58:00Z', action: 'config.updated', target_type: 'secret', target_id: 'sec_[REDACTED]' }],
        config_drift: { drift_status: 'drifted', checked_at: '2026-12-03T02:57:00Z', last_diff_json: [{ path: '/etc/app.env' }] },
        failed_backups: [{ run_id: 'bk-9', started_at: '2026-12-03T01:00:00Z', error_message: 'timeout connecting to s3' }],
        sibling_incidents: [{ id: 'inc-sib', fingerprint: 'fp-sib-01', severity: 'warning', title: 'Gateway 502 spike', opened_at: '2026-12-03T02:59:45Z' }],
      },
      remediation_steps: [
        'Inspect top CPU-consuming processes on edge-01',
        'Verify secret sync status and restart ingress deployment',
      ],
      completed_at: '2026-12-03T03:05:12Z',
    };

    const postGate: { resolve: ((r: Response) => void) | null } = { resolve: null };

    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.includes(`/api/v1/incidents/${INC_1}/rca`) && method === 'POST') {
        postCalls += 1;
        return new Promise<Response>((resolve) => {
          postGate.resolve = resolve;
        });
      }
      if (url.includes(`/api/v1/incidents/${INC_1}/rca`) && method === 'GET') {
        getCalls += 1;
        if (getCalls === 1) {
          return Promise.resolve(jsonRes({ error: { code: 'NOT_FOUND', message: 'Not generated', request_id: 'r-404' } }, 404));
        }
        return Promise.resolve(jsonRes({ data: completedDto, meta: { request_id: 'r-done' } }));
      }
      if (url.includes('/api/v1/incidents/inc-2/rca') && method === 'GET') {
        capturedAbortSignal = init?.signal ?? undefined;
        return new Promise<Response>(() => {});
      }
      return Promise.resolve(jsonRes({ data: null, meta: { request_id: 'r-x' } }, 404));
    });

    const wrapper = mount(IncidentRcaPanel, {
      props: { incident, isOperatorOrHigher: true },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // State 1: Empty with InStreamRedactor guarantee + Generate CTA
    expect(wrapper.text()).toContain('InStreamRedactor');
    const genBtn = wrapper.find('[data-testid="rca-generate-btn"]');
    expect(genBtn.exists()).toBe(true);

    // State 2: Rapid double-click triggers single POST -> Running state
    await genBtn.trigger('click');
    await genBtn.trigger('click');
    expect(postCalls).toBe(1);
    postGate.resolve?.(jsonRes({ data: runningDto, meta: { request_id: 'r-202' } }, 202));
    await flushPromises();

    expect(wrapper.find('[data-testid="rca-running-state"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="rca-refresh-btn"]').exists()).toBe(true);

    // Bounded poll transitions to State 3: Completed
    await vi.advanceTimersByTimeAsync(2600);
    await flushPromises();

    expect(wrapper.text()).toContain('LLM (Redacted)');
    expect(wrapper.text()).toContain('Redacted');
    expect(wrapper.text()).toContain('Worker container leaked connections');
    expect(wrapper.text()).toContain('High node CPU saturation detected');
    expect(wrapper.text()).toContain('Verify secret sync status');
    expect(wrapper.text()).toContain('OTel Error Span');
    expect(wrapper.text()).toContain('Incident Opened');
    expect(wrapper.text()).toContain('ingress · POST /checkout · HTTP 502 · 142 ms');
    expect(wrapper.find('.rca-timeline-item .badge-rose')?.text()).toBe('OTel Error Span');
    expect(wrapper.find('[data-testid="rca-rerun-btn"]').exists()).toBe(true);

    // Switching incident starts abortable fetch & unmount aborts in-flight request
    await wrapper.setProps({ incident: makeIncident({ id: 'inc-2', title: 'Other incident' }) });
    await nextTick();
    expect(capturedAbortSignal?.aborted).toBe(false);
    wrapper.unmount();
    expect(capturedAbortSignal?.aborted).toBe(true);
  });

  it('renders Failed RCA state with Retry CTA and hides mutating controls for viewers', async () => {
    const incident = makeIncident();
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      jsonRes({
        data: {
          id: 'rca-fail',
          workspace_id: WS_A,
          incident_id: INC_1,
          status: 'failed',
          engine: 'deterministic',
          root_cause_summary: null,
          timeline_json: null,
          evidence_json: null,
          remediation_steps: null,
          error_message: 'Upstream OpenAI timeout after 15s',
          locked_until: null,
          requested_by: USER_ADMIN,
          created_at: '2026-12-03T03:00:00Z',
          completed_at: null,
        } satisfies IncidentRcaReportDto,
        meta: { request_id: 'r-fail' },
      }),
    );

    const viewerWrapper = mount(IncidentRcaPanel, {
      props: { incident, isOperatorOrHigher: false },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    expect(viewerWrapper.text()).toContain('Upstream OpenAI timeout after 15s');
    expect(viewerWrapper.find('[data-testid="rca-retry-btn"]').exists()).toBe(false);
    viewerWrapper.unmount();
  });

  it('flattens AlertsView into single 4-tab bar normalizing ?tab=triage -> incidents and embeds IncidentRcaPanel in desktop & mobile drawer', async () => {
    const router = createAppRouter(createMemoryHistory());
    await router.push('/alerts?tab=triage');
    await router.isReady();

    const inc = makeIncident();
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes(`/api/v1/incidents/${INC_1}/rca`)) {
        return jsonRes({ error: { code: 'NOT_FOUND', message: 'Not yet generated', request_id: 'r-404' } }, 404);
      }
      if (url.includes('/api/v1/incidents')) {
        return jsonRes({ data: [inc], meta: { request_id: 'r-inc', has_more: false } });
      }
      if (url.includes('/api/v1/alerts/rules')) return jsonRes({ data: [], meta: { request_id: 'r-rules', has_more: false } });
      if (url.includes('/api/v1/alerts/slos')) return jsonRes({ data: [], meta: { request_id: 'r-slo' } });
      if (url.includes('/api/v1/hosts')) return jsonRes({ data: [], meta: { request_id: 'r-h' } });
      return jsonRes({ data: {}, meta: { request_id: 'r-s' } });
    });

    const wrapper = mount(AlertsView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // Single flattened 4-tab bar, zero legacy .workbench-nav-row
    expect(wrapper.find('.workbench-nav-row').exists()).toBe(false);
    expect(wrapper.findAll('[role="tab"]')).toHaveLength(4);
    expect(router.currentRoute.value.query.tab).toBe('incidents');
    expect(wrapper.find('.incident-detail-pane').findComponent(IncidentRcaPanel).exists()).toBe(true);

    // Compact mobile/tablet viewport opens IncidentDetailDrawer with embedded IncidentRcaPanel
    Object.defineProperty(window, 'innerWidth', { value: 768, writable: true, configurable: true });
    window.dispatchEvent(new Event('resize'));
    await nextTick();

    await wrapper.find('.incident-item-trigger').trigger('click');
    await flushPromises();
    const drawer = document.body.querySelector('.drawer-panel');
    expect(drawer).not.toBeNull();
    expect(drawer?.textContent).toContain('ROOT CAUSE ANALYSIS');
    expect(drawer?.textContent).toContain('Generate RCA');

    wrapper.unmount();
  });
});

describe('Stage 3 M6-C GitOps Webhooks & AutomationView UI v3', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    localStorage.clear();
    sessionStorage.clear();
    document.body.innerHTML = '';
    seedAdminAuth();
  });

  afterEach(() => {
    vi.restoreAllMocks();
    document.body.innerHTML = '';
  });

  it('mounts AutomationView ?tab=gitops, creates webhook with Step-Up Reveal + secret wipe, executes approved sync, and deletes', async () => {
    const router = createAppRouter(createMemoryHistory());
    await router.push('/automation?tab=gitops');
    await router.isReady();

    let webhooks: GitopsWebhookDto[] = [
      {
        id: WH_1,
        workspace_id: WS_A,
        name: 'existing-gitops-hook',
        target_kind: 'playbook',
        target_id: TARGET_PB,
        require_approval: true,
        is_enabled: true,
        created_by: USER_ADMIN,
        last_delivery_at: null,
        last_status: 'queued',
        last_error: null,
        created_at: '2026-12-03T01:00:00Z',
        updated_at: '2026-12-03T01:00:00Z',
      },
    ];
    const capturedExec = {
      headers: null as Headers | null,
      body: null as Record<string, unknown> | null,
    };
    let requireWebhookStepUp = true;
    const deletedIds: string[] = [];

    const appStore = useAppStore();
    const stepUpSpy = vi.spyOn(appStore, 'requestStepUp').mockResolvedValue('sup-gitops-create');

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.includes(`/api/v1/automation/gitops/webhooks/${WH_1}/execute`) && method === 'POST') {
        capturedExec.headers = new Headers(init?.headers);
        capturedExec.body = JSON.parse(String(init?.body ?? '{}'));
        return jsonRes({
          data: {
            webhook_id: WH_1,
            workspace_id: WS_A,
            status: 'executed',
            target_kind: 'playbook',
            target_id: TARGET_PB,
            approval_request_id: APPROVAL_1,
          },
          meta: { request_id: 'r-exec' },
        });
      }
      if (url.includes(`/api/v1/automation/gitops/webhooks/${WH_1}`) && method === 'DELETE') {
        deletedIds.push(WH_1);
        webhooks = webhooks.filter((w) => w.id !== WH_1);
        return jsonRes({ data: { deleted: true, id: WH_1 }, meta: { request_id: 'r-del' } });
      }
      if (url.includes('/api/v1/automation/gitops/webhooks') && method === 'POST') {
        if (requireWebhookStepUp) {
          requireWebhookStepUp = false;
          return jsonRes(
            {
              error: {
                code: 'STEP_UP_REQUIRED',
                message: 'TOTP verification required',
                request_id: 'r-su-hook',
              },
            },
            403,
          );
        }
        const body = JSON.parse(String(init?.body ?? '{}'));
        const created: GitopsWebhookDto = {
          id: 'wh-created-2',
          workspace_id: WS_A,
          name: body.name,
          target_kind: body.target_kind,
          target_id: body.target_id,
          require_approval: body.require_approval,
          is_enabled: body.is_enabled,
          created_by: USER_ADMIN,
          last_delivery_at: null,
          last_status: null,
          last_error: null,
          created_at: '2026-12-03T04:10:00Z',
          updated_at: '2026-12-03T04:10:00Z',
          webhook_secret: 'whsec_ephemeral_reveal_9988',
        };
        webhooks = [created, ...webhooks];
        return jsonRes({ data: created, meta: { request_id: 'r-create' } }, 201);
      }
      if (url.includes('/api/v1/automation/gitops/webhooks') && method === 'GET') {
        return jsonRes({ data: webhooks, meta: { request_id: 'r-wh' } });
      }
      if (url.includes('/api/v1/automation/playbooks')) {
        return jsonRes({
          data: [
            {
              id: TARGET_PB,
              workspace_id: WS_A,
              name: 'Deploy Stack',
              trigger_kind: 'incident',
              trigger_filter: { cooldown_secs: 60 },
              compiled_command: { kind: 'inspect_host', node_id: 'node-1' },
              pre_approved: true,
              enabled: true,
              next_run_at: null,
              locked_until: null,
              last_triggered_at: null,
              created_at: '2026-12-01T00:00:00Z',
            },
          ],
          meta: { request_id: 'r-pb', has_more: false },
        });
      }
      if (url.includes('/api/v1/clusters')) return jsonRes({ data: [], meta: { request_id: 'r-cl' } });
      if (url.includes('/api/v1/workloads/docker/stacks')) return jsonRes({ data: [], meta: { request_id: 'r-st' } });
      if (url.includes('/api/v1/hosts')) return jsonRes({ data: [], meta: { request_id: 'r-h' } });
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrapper = mount(AutomationView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();

    expect(wrapper.findAll('[role="tab"]')).toHaveLength(6);
    expect(wrapper.findComponent(GitOpsWebhooksTab).exists()).toBe(true);
    expect(wrapper.text()).toContain('existing-gitops-hook');

    // Open CreateGitOpsWebhookModal -> Step-Up bound -> One-Time Secret Reveal -> Wipe on close
    await wrapper.find('[data-testid="gitops-create-btn"]').trigger('click');
    await nextTick();
    expect(wrapper.findComponent(CreateGitOpsWebhookModal).exists()).toBe(true);

    // Verify modal <USelect> listbox portal renders above .modal-backdrop (z-100) and below StepUpTotpModal (z-[140])
    const kindTrigger = document.body.querySelector<HTMLElement>('[data-testid="gitops-kind-select"]')!;
    expect(kindTrigger).not.toBeNull();
    kindTrigger.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await nextTick();
    const portalContent = document.body.querySelector<HTMLElement>('[data-slot="content"]');
    expect(portalContent?.className).toContain('z-[120]');

    // Switching target_kind to a kind with an empty catalog resets targetId instead of retaining old UUID
    const dockerOpt = Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]')).find(
      (el) => el.textContent?.trim() === 'Docker Stack',
    );
    expect(dockerOpt).toBeDefined();
    dockerOpt?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await flushPromises();
    const targetSelect = document.body.querySelector<HTMLSelectElement>('[data-testid="gitops-target-select"]')!;
    expect(targetSelect).not.toBeNull();
    expect(targetSelect.value).toBe('');
    expect(document.body.querySelector('[data-testid="gitops-target-id-input"]')).toBeNull();

    // Switch back to Typed Playbook (catalog has TARGET_PB)
    kindTrigger.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await nextTick();
    const playbookOpt = Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]')).find(
      (el) => el.textContent?.trim() === 'Typed Playbook',
    );
    playbookOpt?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await flushPromises();

    const nameInput = document.body.querySelector<HTMLInputElement>('[data-testid="gitops-name-input"]')!;
    nameInput.value = 'prod-gitops-hook';
    nameInput.dispatchEvent(new Event('input'));
    const pbTargetSel = document.body.querySelector<HTMLSelectElement>('[data-testid="gitops-target-select"]')!;
    pbTargetSel.value = TARGET_PB;
    pbTargetSel.dispatchEvent(new Event('change'));
    await nextTick();

    // First attempt simulates 403 STEP_UP_REQUIRED? Already works directly via createGitOpsWebhook; test step-up on 403 too!
    document.body
      .querySelector<HTMLFormElement>('[data-testid="gitops-create-form"]')
      ?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();

    expect(document.body.textContent).toContain('whsec_ephemeral_reveal_9988');
    expect(document.body.textContent).toContain('X-Hub-Signature-256');

    document.body.querySelector<HTMLButtonElement>('[data-testid="gitops-reveal-done-btn"]')?.click();
    await nextTick();
    expect(document.body.textContent).not.toContain('whsec_ephemeral_reveal_9988');

    // Execute Approved Sync flow
    await wrapper.find(`[data-testid="gitops-execute-${WH_1}"]`).trigger('click');
    await nextTick();
    const shaInput = document.body.querySelector<HTMLInputElement>('[data-testid="gitops-exec-sha-input"]')!;
    shaInput.value = SHA_64;
    shaInput.dispatchEvent(new Event('input'));
    const appInput = document.body.querySelector<HTMLInputElement>('[data-testid="gitops-exec-approval-input"]')!;
    appInput.value = APPROVAL_1;
    appInput.dispatchEvent(new Event('input'));
    await nextTick();

    document.body
      .querySelector<HTMLFormElement>('[data-testid="gitops-exec-form"]')
      ?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();

    expect(capturedExec.headers?.get('X-Approval-Request-Id')).toBe(APPROVAL_1);
    expect(capturedExec.body).toEqual({ payload_sha256: SHA_64 });

    // Delete webhook
    await wrapper.find(`[data-testid="gitops-delete-${WH_1}"]`).trigger('click');
    await flushPromises();
    expect(deletedIds).toEqual([WH_1]);
    expect(stepUpSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        action: 'gitops.create_webhook',
        targetId: 'prod-gitops-hook',
      }),
    );

    wrapper.unmount();
  });

  it('handles Step-Up + optional 4-Eyes approval modal when DELETE /gitops/webhooks/{id} returns APPROVAL_REQUIRED', async () => {
    const webhooks: GitopsWebhookDto[] = [
      {
        id: WH_1,
        workspace_id: WS_A,
        name: 'guarded-gitops-hook',
        target_kind: 'playbook',
        target_id: TARGET_PB,
        require_approval: true,
        is_enabled: true,
        created_by: USER_ADMIN,
        last_delivery_at: null,
        last_status: null,
        last_error: null,
        created_at: '2026-12-03T01:00:00Z',
        updated_at: '2026-12-03T01:00:00Z',
      },
    ];
    const deleteAttempts: { stepUp: string | null; approval: string | null }[] = [];
    const appStore = useAppStore();
    const stepUpSpy = vi.spyOn(appStore, 'requestStepUp').mockResolvedValue('sup-del-wh-1');

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);
      if (url.includes(`/api/v1/automation/gitops/webhooks/${WH_1}`) && method === 'DELETE') {
        const stepUp = headers.get('X-Step-Up-Token');
        const approval = headers.get('X-Approval-Request-Id');
        deleteAttempts.push({ stepUp, approval });
        if (!stepUp && !approval) {
          return jsonRes(
            { error: { code: 'STEP_UP_REQUIRED', message: 'Step-Up required', request_id: 'r-su' } },
            403,
          );
        }
        if (!approval) {
          return jsonRes(
            {
              error: {
                code: 'APPROVAL_REQUIRED',
                message: '4-Eyes approval X-Approval-Request-Id required for gitops.delete_webhook',
                request_id: 'r-4e',
              },
            },
            403,
          );
        }
        return jsonRes({ data: { deleted: true, id: WH_1 }, meta: { request_id: 'r-ok' } });
      }
      if (url.includes('/api/v1/approvals') && method === 'GET') {
        return jsonRes({ data: [], meta: { request_id: 'r-apr' } });
      }
      if (url.includes('/api/v1/automation/gitops/webhooks') && method === 'GET') {
        return jsonRes({ data: webhooks, meta: { request_id: 'r-list' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrapper = mount(GitOpsWebhooksTab, {
      props: {
        isAdmin: true,
        isOperatorOrHigher: true,
        workspaceId: WS_A,
        playbooks: [],
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // First click triggers Step-Up, then hits 403 APPROVAL_REQUIRED -> opens 4-Eyes delete modal
    await wrapper.find(`[data-testid="gitops-delete-${WH_1}"]`).trigger('click');
    await flushPromises();
    await nextTick();

    expect(stepUpSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        action: ACTION_GITOPS_DELETE_WEBHOOK,
        targetId: WH_1,
      }),
    );
    expect(document.body.querySelector('[data-testid="gitops-delete-approval-modal"]')).not.toBeNull();

    // Reveal helper & confirm canonical JSON payload matches Rust wire contract byte-for-byte
    document.body.querySelector<HTMLButtonElement>('[data-testid="gitops-delete-toggle-helper"]')?.click();
    await nextTick();
    expect(document.body.textContent).toContain(
      JSON.stringify({ target_id: TARGET_PB, target_kind: 'playbook', webhook_id: WH_1 }),
    );

    const approvalInput = document.body.querySelector<HTMLInputElement>(
      '[data-testid="gitops-delete-approval-input"]',
    )!;
    approvalInput.value = APPROVAL_1;
    approvalInput.dispatchEvent(new Event('input'));
    await nextTick();

    document.body
      .querySelector<HTMLFormElement>('[data-testid="gitops-delete-form"]')
      ?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    await nextTick();

    expect(deleteAttempts.at(-1)?.approval).toBe(APPROVAL_1);
    expect(document.body.querySelector('[data-testid="gitops-delete-approval-modal"]')).toBeNull();
    expect(wrapper.find(`[data-testid="gitops-delete-${WH_1}"]`).exists()).toBe(false);
    expect(wrapper.text()).toContain('Deleted GitOps webhook "guarded-gitops-hook".');
    wrapper.unmount();
  });
});

describe('Stage 3 M6-C Telegram 4-Eyes Binding & SettingsView UI v3', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    localStorage.clear();
    sessionStorage.clear();
    document.body.innerHTML = '';
    seedAdminAuth();
  });

  afterEach(() => {
    vi.restoreAllMocks();
    document.body.innerHTML = '';
  });

  it('normalizes /settings?tab=rbac -> access with unified 4-tab bar, renders Telegram UID + 4-Eyes Ready, and binds self & peer UIDs', async () => {
    const router = createAppRouter(createMemoryHistory());
    await router.push('/settings?tab=rbac');
    await router.isReady();

    let tgMembers: TelegramMemberDto[] = [
      {
        user_id: USER_ADMIN,
        email: 'admin@local',
        display_name: 'Admin Self',
        role: 'admin',
        is_active: true,
        telegram_user_id: null,
        created_at: '2026-12-01T00:00:00Z',
      },
      {
        user_id: USER_OTHER,
        email: 'ops2@local',
        display_name: 'Peer Admin',
        role: 'admin',
        is_active: true,
        telegram_user_id: 11223344,
        created_at: '2026-12-01T00:00:00Z',
      },
    ];

    const bindCalls: { uid: string; headers: Headers; body: Record<string, unknown> }[] = [];
    const appStore = useAppStore();
    const stepUpSpy = vi
      .spyOn(appStore, 'requestStepUp')
      .mockResolvedValueOnce('sup-bind-self')
      .mockResolvedValueOnce('sup-bind-peer');

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);
      if (url.includes('/api/v1/automation/telegram/members/') && method === 'PUT') {
        const uid = url.split('/').pop() ?? '';
        const body = JSON.parse(String(init?.body ?? '{}'));
        bindCalls.push({ uid, headers, body });
        const stepUpTok = headers.get('X-Step-Up-Token');
        if (!stepUpTok) {
          return jsonRes(
            {
              error: {
                code: 'STEP_UP_REQUIRED',
                message: 'Step-Up required',
                request_id: 'r-su',
              },
            },
            403,
          );
        }
        tgMembers = tgMembers.map((m) =>
          m.user_id === uid ? { ...m, telegram_user_id: body.telegram_user_id } : m,
        );
        const updated = tgMembers.find((m) => m.user_id === uid)!;
        return jsonRes({ data: updated, meta: { request_id: 'r-tg-put' } });
      }
      if (url.includes('/api/v1/automation/telegram/members') && method === 'GET') {
        return jsonRes({ data: tgMembers, meta: { request_id: 'r-tg-list' } });
      }
      if (url.includes('/api/v1/workspaces/members')) {
        return jsonRes({
          data: tgMembers.map((m) => ({
            workspace_id: WS_A,
            user_id: m.user_id,
            email: m.email,
            display_name: m.display_name,
            role: m.role,
            totp_enabled: true,
            is_active: m.is_active,
            created_at: m.created_at,
          })),
          meta: { request_id: 'r-mem', has_more: false },
        });
      }
      if (url.includes('/api/v1/settings')) {
        return jsonRes({
          data: {
            workspace_id: WS_A,
            name: 'Prod Core',
            require_four_eyes: true,
            retention: { raw_metrics_days: 7, metrics_1m_days: 90, audit_events_days: 365 },
          },
          meta: { request_id: 'r-set' },
        });
      }
      if (url.includes('/api/v1/auth/api-keys')) return jsonRes({ data: [], meta: { request_id: 'r-ak' } });
      if (url.includes('/api/v1/audit')) return jsonRes({ data: [], meta: { request_id: 'r-aud', has_more: false } });
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrapper = mount(SettingsView, {
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await flushPromises();

    // Unified 4-tab <UnderlineTabs> bar, ZERO .settings-rail, ?tab=rbac normalized to 'access'
    expect(wrapper.find('.settings-rail').exists()).toBe(false);
    expect(wrapper.findAll('[role="tab"]')).toHaveLength(4);
    expect(wrapper.findAll('[role="tab"]')[1].attributes('aria-selected')).toBe('true');
    expect(wrapper.text()).toContain('11223344');
    expect(wrapper.text()).toContain('4-Eyes Ready');

    // 1. Self-bind Telegram UID (Step-Up only, no 4-Eyes required)
    await wrapper.find(`[data-testid="bind-telegram-btn-${USER_ADMIN}"]`).trigger('click');
    await nextTick();
    expect(wrapper.findComponent(BindTelegramUidModal).exists()).toBe(true);
    expect(document.body.querySelector('.modal-backdrop')).not.toBeNull();
    expect(document.body.querySelector('[data-testid="tg-bind-approval-input"]')).toBeNull();

    const tgInput = document.body.querySelector<HTMLInputElement>('[data-testid="tg-bind-uid-input"]')!;
    tgInput.value = '-5';
    tgInput.dispatchEvent(new Event('input'));
    await nextTick();
    expect(
      document.body.querySelector<HTMLButtonElement>('[data-testid="tg-bind-submit-btn"]')?.disabled,
    ).toBe(true);

    tgInput.value = '99887766';
    tgInput.dispatchEvent(new Event('input'));
    await nextTick();
    document.body
      .querySelector<HTMLFormElement>('[data-testid="tg-bind-form"]')
      ?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();

    expect(stepUpSpy).toHaveBeenNthCalledWith(
      1,
      expect.objectContaining({ action: 'member.bind_telegram', targetId: USER_ADMIN }),
    );
    expect(bindCalls.some((c) => c.uid === USER_ADMIN && c.body.telegram_user_id === 99887766)).toBe(true);

    // 2. Cross-member bind requires 4-Eyes X-Approval-Request-Id + canonical JSON helper
    await wrapper.find(`[data-testid="bind-telegram-btn-${USER_OTHER}"]`).trigger('click');
    await nextTick();
    const approvalInput = document.body.querySelector<HTMLInputElement>('[data-testid="tg-bind-approval-input"]');
    expect(approvalInput).not.toBeNull();
    expect(document.body.textContent).toContain('"telegram_user_id":11223344');

    const peerInput = document.body.querySelector<HTMLInputElement>('[data-testid="tg-bind-uid-input"]')!;
    peerInput.value = '44556677';
    peerInput.dispatchEvent(new Event('input'));
    await nextTick();
    expect(
      document.body.querySelector<HTMLButtonElement>('[data-testid="tg-bind-submit-btn"]')?.disabled,
    ).toBe(true);

    approvalInput!.value = APPROVAL_1;
    approvalInput!.dispatchEvent(new Event('input'));
    await nextTick();
    document.body
      .querySelector<HTMLFormElement>('[data-testid="tg-bind-form"]')
      ?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();

    const peerPut = bindCalls.find((c) => c.uid === USER_OTHER && c.headers.get('X-Step-Up-Token') === 'sup-bind-peer');
    expect(peerPut).toBeDefined();
    expect(peerPut?.headers.get('X-Approval-Request-Id')).toBe(APPROVAL_1);
    expect(peerPut?.body).toEqual({ telegram_user_id: 44556677 });

    // 3. Channels tab shows updated heading + bound admin count badge + link to ?tab=access
    await wrapper.findAll('[role="tab"]')[2].trigger('click');
    await flushPromises();
    expect(wrapper.findComponent(ChannelsTab).text()).toContain('Telegram (Alerts & Interactive 4-Eyes)');
    expect(wrapper.findComponent(ChannelsTab).text()).toContain('2 Bound Admins');

    wrapper.unmount();
  });
});
