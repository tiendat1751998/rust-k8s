import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { nextTick } from 'vue';
import ui from '@nuxt/ui/vue-plugin';
import { CANONICAL_ROUTES, createAppRouter } from '@/router';
import { useAuthStore } from '@/stores/authStore';
import { ApiError } from '@/api/client';
import {
  listLogArchives,
  listLogSources,
  queryLogArchive,
  queryLogHistogram,
  queryLogs,
  shipLogArchives,
  type LogArchiveDto,
  type LogSourceInfoDto,
} from '@/api/logs';
import {
  buildWaterfallRows,
  getOtelTrace,
  listOtelTraces,
  type OtelSpanDto,
  type TraceSummaryDto,
} from '@/api/traces';
import { formatDurationUs } from '@/utils/format';
import LogsView from '@/views/LogsView.vue';
import LogArchivesTab from '@/components/logs/LogArchivesTab.vue';
import TraceWaterfallTab from '@/components/logs/TraceWaterfallTab.vue';
import TraceWaterfallDrawer from '@/components/logs/TraceWaterfallDrawer.vue';

const WS_A = '11111111-2222-4333-8444-555555555555';
const WS_B = '99999999-8888-4777-8666-555555555555';
const NODE_1 = 'aaaa1111-2222-4333-8444-555555555555';
const ARCH_1 = 'bbbb1111-2222-4333-8444-555555555555';
const ARCH_2 = 'cccc1111-2222-4333-8444-555555555555';
const TRACE_1 = '0123456789abcdef0123456789abcdef';
const TRACE_2 = 'fedcba9876543210fedcba9876543210';

const jsonRes = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

const makeUser = (role: 'admin' | 'operator' | 'viewer' = 'operator') => ({
  id: `u-${role}`,
  email: `${role}@local`,
  display_name: role,
  role,
  workspace_id: WS_A,
  totp_enabled: true,
  workspaces: [
    { id: WS_A, name: 'Alpha Prod', role },
    { id: WS_B, name: 'Beta Staging', role },
  ],
});

const makeHost = (id = NODE_1, hostname = 'edge-log-01') => ({
  id,
  workspace_id: WS_A,
  cluster_id: null,
  hostname,
  runtime_kind: 'docker' as const,
  status: 'online' as const,
  agent_version: '0.4.0',
  os_arch: 'linux/amd64',
  host_shell_enabled: false,
  last_heartbeat_at: '2026-12-01T12:00:00Z',
  checked_at: '2026-12-01T12:00:00Z',
  metadata: {},
  tunnel_connected: true,
  tunnel_rtt_ms: 4,
  dropped_logs_total: 0,
  created_at: '2026-12-01T00:00:00Z',
  updated_at: '2026-12-01T12:00:00Z',
});

const makeSource = (overrides: Partial<LogSourceInfoDto> = {}): LogSourceInfoDto => ({
  path: '/var/log/syslog',
  active_bytes: 4096,
  rotated_segments: 3,
  rotated_bytes: 24576,
  ...overrides,
});

const makeArchive = (overrides: Partial<LogArchiveDto> = {}): LogArchiveDto => ({
  id: ARCH_1,
  workspace_id: WS_A,
  node_id: NODE_1,
  source: '/var/log/syslog',
  bucket: 'k8sagents-logs',
  object_key: `${WS_A}/${NODE_1}/syslog-20261201.log.gz`,
  codec: 'gzip',
  min_ts: '2026-12-01T10:00:00Z',
  max_ts: '2026-12-01T11:00:00Z',
  line_count: 1420,
  raw_bytes: 262144,
  compressed_bytes: 32768,
  sha256_hex: 'ab'.repeat(32),
  created_at: '2026-12-01T11:01:00Z',
  ...overrides,
});

const makeTraceSummary = (overrides: Partial<TraceSummaryDto> = {}): TraceSummaryDto => ({
  trace_id: TRACE_1,
  root_span_name: 'http_request',
  service_name: 'control-plane',
  http_method: 'GET',
  http_route: '/api/v1/logs/archives',
  http_status: 200,
  status_code: 'ok',
  started_at: '2026-12-01T11:55:00Z',
  duration_us: 12500,
  span_count: 3,
  ...overrides,
});

const makeSpans = (): OtelSpanDto[] => [
  {
    trace_id: TRACE_1,
    span_id: '0000000000000001',
    parent_span_id: null,
    service_name: 'control-plane',
    span_name: 'http_request',
    started_at: '2026-12-01T11:55:00.000Z',
    offset_us: 0,
    duration_us: 10000,
    http_method: 'GET',
    http_route: '/api/v1/logs/archives',
    http_status: 200,
    status_code: 'ok',
    attributes: { request_id: 'req-001', auth_token: '[REDACTED]' },
  },
  {
    trace_id: TRACE_1,
    span_id: '0000000000000002',
    parent_span_id: '0000000000000001',
    service_name: 'control-plane',
    span_name: 'list_archives',
    started_at: '2026-12-01T11:55:00.002Z',
    offset_us: 2000,
    duration_us: 6000,
    http_method: null,
    http_route: null,
    http_status: null,
    status_code: 'ok',
    attributes: { db_system: 'postgresql' },
  },
  {
    trace_id: TRACE_1,
    span_id: '0000000000000003',
    parent_span_id: '0000000000000002',
    service_name: 'control-plane',
    span_name: 's3_verify_sha256',
    started_at: '2026-12-01T11:55:00.005Z',
    offset_us: 5000,
    duration_us: 50,
    http_method: null,
    http_route: null,
    http_status: 502,
    status_code: 'error',
    attributes: { error_msg: 'upstream timeout' },
  },
];

class StubWebSocket {
  static instances: StubWebSocket[] = [];
  readonly url: string;
  readonly protocols?: string | string[];
  readyState = 1;
  closedCount = 0;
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

  close(): void {
    this.closedCount += 1;
    this.readyState = 3;
    this.onclose?.({ code: 1000 } as CloseEvent);
  }
}

describe('Stage 3 M4-C Logs Explorer, S3 Cold Archives & OTel Trace Waterfall UI', () => {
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

  it('Class 1: preserves 14 canonical routes, formats duration units, validates until >= since, and enforces M4-A API contracts & waterfall math', async () => {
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

    expect(formatDurationUs(null)).toBe('--');
    expect(formatDurationUs(420)).toBe('420 µs');
    expect(formatDurationUs(12500)).toBe('12.5 ms');
    expect(formatDurationUs(1500000)).toBe('1.5 s');

    useAuthStore().setSession('jwt-op', makeUser('operator'));

    const seenCalls: { url: string; method: string; body?: string }[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      seenCalls.push({
        url: String(input),
        method: init?.method ?? 'GET',
        body: typeof init?.body === 'string' ? init.body : undefined,
      });
      return jsonRes({ data: [], meta: { request_id: 'r-ok', has_more: false } });
    });

    // Rejects until < since client-side without touching fetch
    await expect(
      queryLogs({
        node_id: NODE_1,
        since: '2026-12-01T12:00:00Z',
        until: '2026-12-01T10:00:00Z',
      }),
    ).rejects.toBeInstanceOf(ApiError);
    await expect(
      queryLogHistogram({
        node_id: NODE_1,
        since: '2026-12-01T12:00:00Z',
        until: '2026-12-01T10:00:00Z',
      }),
    ).rejects.toBeInstanceOf(ApiError);
    await expect(
      listOtelTraces({
        since: '2026-12-01T12:00:00Z',
        until: '2026-12-01T10:00:00Z',
      }),
    ).rejects.toBeInstanceOf(ApiError);
    expect(seenCalls).toHaveLength(0);

    // Valid M4-A calls hit exact endpoints & query params
    await queryLogs({
      node_id: NODE_1,
      source: '/var/log/syslog',
      q: 'oom',
      since: '2026-12-01T10:00:00Z',
      until: '2026-12-01T11:00:00Z',
      include_rotated: true,
      limit: 100,
    });
    expect(seenCalls[0].url).toContain('/api/v1/logs/query?');
    expect(seenCalls[0].url).toContain('include_rotated=true');
    expect(seenCalls[0].url).toContain('since=2026-12-01T10%3A00%3A00Z');
    expect(seenCalls[0].url).toContain('until=2026-12-01T11%3A00%3A00Z');
    expect(seenCalls[0].url).toContain('source=%2Fvar%2Flog%2Fsyslog');

    await queryLogHistogram({
      node_id: NODE_1,
      source: '/var/log/syslog',
      since: '2026-12-01T10:00:00Z',
      until: '2026-12-01T11:00:00Z',
      include_rotated: true,
    });
    expect(seenCalls[1].url).toContain('/api/v1/logs/histogram?');
    expect(seenCalls[1].url).toContain('include_rotated=true');

    await listLogSources(NODE_1);
    expect(seenCalls[2].url).toBe(`/api/v1/logs/sources?node_id=${NODE_1}`);

    await listLogArchives({ node_id: NODE_1, source: '/var/log/syslog', limit: 25 });
    expect(seenCalls[3].url).toContain('/api/v1/logs/archives?');
    expect(seenCalls[3].url).toContain(`node_id=${NODE_1}`);

    await shipLogArchives(NODE_1);
    expect(seenCalls[4].url).toBe('/api/v1/logs/archives/ship');
    expect(seenCalls[4].method).toBe('POST');
    expect(seenCalls[4].body).toBe(JSON.stringify({ node_id: NODE_1 }));

    await queryLogArchive(ARCH_1, { q: 'panic', level: 'ALL', limit: 100 });
    expect(seenCalls[5].url).toContain(`/api/v1/logs/archives/${ARCH_1}/query?`);
    expect(seenCalls[5].url).not.toContain('level=ALL');

    await queryLogArchive(ARCH_1, { q: 'panic', level: 'ERROR', limit: 50 });
    expect(seenCalls[6].url).toContain('level=error');

    await listOtelTraces({ status: 'all', min_duration_ms: 25, q: '/archives' });
    expect(seenCalls[7].url).toContain('/api/v1/logs/traces?');
    expect(seenCalls[7].url).not.toContain('status=');
    expect(seenCalls[7].url).toContain('min_duration_ms=25');

    await getOtelTrace(TRACE_1);
    expect(seenCalls[8].url).toBe(`/api/v1/logs/traces/${TRACE_1}`);

    // Waterfall builder computes tree depth, cycle safety, and min 1.5% bar width
    const rows = buildWaterfallRows(makeSpans(), 10000);
    expect(rows).toHaveLength(3);
    expect(rows.map((r) => [r.span.span_id, r.depth, r.offsetPct, r.widthPct])).toEqual([
      ['0000000000000001', 0, 0, 100],
      ['0000000000000002', 1, 20, 60],
      ['0000000000000003', 2, 50, 1.5],
    ]);

    const nanRows = buildWaterfallRows(
      [{ ...makeSpans()[0], offset_us: Number.NaN, duration_us: Number.POSITIVE_INFINITY }],
      Number.NaN,
    );
    expect(nanRows[0].offsetPct).toBe(0);
    expect(nanRows[0].widthPct).toBe(100);
  });

  it('Class 2 & 3: LogsView switches 3 workbench tabs, cleans up WS on tab switch, loads multi-source rotated logs, and blocks invalid custom range', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-op', makeUser('operator'));
    const router = createAppRouter(createMemoryHistory());
    await router.push(`/logs?node=${NODE_1}`);
    await router.isReady();

    const logQueryUrls: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const ws = new Headers(init?.headers).get('X-Workspace-Id');
      if (url.includes('/api/v1/hosts')) {
        if (ws === WS_B) {
          return jsonRes({ data: [], meta: { request_id: 'r-hb' } });
        }
        return jsonRes({ data: [makeHost()], meta: { request_id: 'r-h' } });
      }
      if (url.includes('/api/v1/auth/ws-ticket')) {
        return jsonRes({ data: { ticket: 'ws-t-m4' }, meta: { request_id: 'r-tk' } });
      }
      if (url.includes('/api/v1/logs/sources')) {
        return jsonRes({
          data: [makeSource(), makeSource({ path: '/var/log/nginx/error.log', active_bytes: 1024, rotated_segments: 1, rotated_bytes: 2048 })],
          meta: { request_id: 'r-src' },
        });
      }
      if (url.includes('/api/v1/logs/query')) {
        logQueryUrls.push(url);
        return jsonRes({
          data: [
            {
              ts: '2026-12-01T11:30:00Z',
              node: 'edge-log-01',
              source: '/var/log/syslog',
              level: 'ERROR',
              line: 'rotated historical match token=[REDACTED]',
            },
          ],
          meta: { request_id: 'r-q', has_more: false },
        });
      }
      if (url.includes('/api/v1/logs/archives')) {
        return jsonRes({ data: [makeArchive()], meta: { request_id: 'r-a', has_more: false } });
      }
      if (url.includes('/api/v1/logs/traces')) {
        return jsonRes({ data: [makeTraceSummary()], meta: { request_id: 'r-tr', has_more: false } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrapper = mount(LogsView, { global: { plugins: [router, ui] }, attachTo: document.body });
    await flushPromises();

    // 3 workbench tabs rendered inside top segmented control
    const tabBtns = wrapper.findAll('[data-testid^="logs-tab-"]');
    expect(tabBtns.map((b) => b.text())).toEqual([
      'Live & History',
      'Cold Archives (S3)',
      'OTel Traces',
    ]);

    // Multi-source selector shows active bytes + rotated segments
    await wrapper.find('[data-testid="logs-source-select"]').trigger('click');
    await flushPromises();
    const srcOptions = Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]'));
    const syslogOption = srcOptions.find((o) => o.textContent?.includes('/var/log/syslog'));
    expect(syslogOption).toBeDefined();
    expect(syslogOption?.textContent).toContain('3 rotated');
    expect(wrapper.find('[data-testid="log-source-segments-badge"]').text()).toContain('4 rotated');

    // Select source + Last 1h preset + Include Rotated (.gz / .zst) checkbox
    syslogOption?.click();
    await flushPromises();
    await wrapper.find('[data-testid="logs-preset-1h"]').trigger('click');
    await flushPromises();
    const rotCheck = wrapper.find<HTMLInputElement>('[data-testid="logs-include-rotated-checkbox"]');
    await rotCheck.setValue(true);
    await flushPromises();

    const lastQueryUrl = logQueryUrls.at(-1) ?? '';
    expect(lastQueryUrl).toContain('include_rotated=true');
    expect(lastQueryUrl).toContain('source=%2Fvar%2Flog%2Fsyslog');
    expect(lastQueryUrl).toContain('since=');
    expect(lastQueryUrl).toContain('until=');
    expect(wrapper.text()).toContain('rotated historical match');

    // Custom Range validation rejects until < since without calling /api/v1/logs/query
    const countBeforeInvalid = logQueryUrls.length;
    await wrapper.find('[data-testid="logs-preset-custom"]').trigger('click');
    await nextTick();
    await wrapper.find('[data-testid="logs-since-input"]').setValue('2026-12-01T14:00:00Z');
    await wrapper.find('[data-testid="logs-until-input"]').setValue('2026-12-01T12:00:00Z');
    await wrapper.find('[data-testid="logs-apply-range-btn"]').trigger('click');
    await flushPromises();
    expect(logQueryUrls.length).toBe(countBeforeInvalid);
    expect(wrapper.text()).toContain('until');

    // Switching to Cold Archives cleans up live WS sockets & syncs ?tab=archives
    const openWsCount = StubWebSocket.instances.length;
    expect(openWsCount).toBeGreaterThan(0);
    await wrapper.find('[data-testid="logs-tab-archives"]').trigger('click');
    await flushPromises();
    expect(router.currentRoute.value.query.tab).toBe('archives');
    expect(StubWebSocket.instances[0].closedCount).toBeGreaterThan(0);
    expect(wrapper.text()).toContain('/var/log/syslog');

    // Switching to OTel Traces syncs ?tab=traces
    await wrapper.find('[data-testid="logs-tab-traces"]').trigger('click');
    await flushPromises();
    expect(router.currentRoute.value.query.tab).toBe('traces');
    expect(wrapper.text()).toContain('/api/v1/logs/archives');

    // Switching back to Live & History and changing workspace clears WS_A buffer & sources immediately
    await wrapper.find('[data-testid="logs-tab-stream"]').trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('rotated historical match');
    auth.setWorkspaceId(WS_B);
    await flushPromises();
    expect(wrapper.text()).not.toContain('rotated historical match');
    expect(wrapper.find('[data-testid="log-source-segments-badge"]').exists()).toBe(false);

    wrapper.unmount();
  });

  it('Class 2 & 3: LogArchivesTab renders paginated archives, enforces double-submit + 503 S3 notice on Ship, and searches archive lines in SlideOverDrawer', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-op', makeUser('operator'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/logs?tab=archives');
    await router.isReady();

    let shipCalls = 0;
    const shipGate: { resolve: ((r: Response) => void) | null } = { resolve: null };
    let failShip503 = false;
    const queryUrls: string[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const ws = new Headers(init?.headers).get('X-Workspace-Id');
      if (url.includes('/api/v1/logs/archives/ship') && method === 'POST') {
        shipCalls += 1;
        if (failShip503) {
          return jsonRes(
            {
              error: {
                code: 'SERVICE_UNAVAILABLE',
                message: 'cold log archiving is disabled (LOG_ARCHIVE_S3_URI is not configured)',
                request_id: 'r-503',
              },
            },
            503,
          );
        }
        return new Promise<Response>((resolve) => {
          shipGate.resolve = resolve;
        });
      }
      if (url.includes(`/api/v1/logs/archives/${ARCH_1}/query`)) {
        queryUrls.push(url);
        return jsonRes({
          data: {
            archive_id: ARCH_1,
            node_id: NODE_1,
            source: '/var/log/syslog',
            bucket: 'k8sagents-logs',
            object_key: `${WS_A}/${NODE_1}/syslog-20261201.log.gz`,
            codec: 'gzip',
            total_matched: 1,
            truncated: false,
            items: [
              {
                line_number: 42,
                line: '2026-12-01T10:42:00Z ERROR auth token=[REDACTED] rejected',
              },
            ],
          },
          meta: { request_id: 'r-aq' },
        });
      }
      if (url.includes('/api/v1/logs/archives')) {
        if (ws === WS_B) {
          return jsonRes({ data: [], meta: { request_id: 'r-ab', has_more: false } });
        }
        if (url.includes('cursor=cur-2')) {
          return jsonRes({
            data: [
              makeArchive({
                id: ARCH_2,
                source: '/var/log/kern.log',
                codec: 'zstd',
                sha256_hex: 'cd'.repeat(32),
              }),
            ],
            meta: { request_id: 'r-a2', has_more: false, next_cursor: null },
          });
        }
        return jsonRes({
          data: [makeArchive()],
          meta: { request_id: 'r-a1', has_more: true, next_cursor: 'cur-2' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const tabWrap = mount(LogArchivesTab, {
      props: {
        hosts: [makeHost()],
        isOperatorOrHigher: true,
        workspaceId: WS_A,
      },
      global: { plugins: [router] },
      attachTo: document.body,
    });
    await flushPromises();

    // Only 1 primary CTA ("Ship Rotated Logs")
    expect(tabWrap.findAll('.btn-primary')).toHaveLength(1);
    expect(tabWrap.text()).toContain('/var/log/syslog');
    expect(tabWrap.text()).toContain('gzip');
    expect(tabWrap.text()).toContain('abababababab...');

    // Pagination loads next page via cursor
    await tabWrap.find('[data-testid="archives-load-more-btn"]').trigger('click');
    await flushPromises();
    expect(tabWrap.text()).toContain('/var/log/kern.log');
    expect(tabWrap.text()).toContain('zstd');

    // Double-click Ship triggers single POST until resolved
    const shipBtn = tabWrap.find('[data-testid="ship-archives-btn"]');
    await shipBtn.trigger('click');
    await shipBtn.trigger('click');
    await nextTick();
    expect(shipCalls).toBe(1);
    shipGate.resolve?.(jsonRes({ data: [makeArchive()], meta: { request_id: 'r-ship' } }));
    await flushPromises();

    // 503 unconfigured S3 notice renders honestly
    failShip503 = true;
    await shipBtn.trigger('click');
    await flushPromises();
    expect(tabWrap.find('[data-testid="archive-ship-error"]').text()).toContain('LOG_ARCHIVE_S3_URI');

    // Open Search Archive SlideOverDrawer (<Teleport to="body">) and run query with q & level
    await tabWrap.find(`[data-testid="archive-search-btn-${ARCH_1}"]`).trigger('click');
    await flushPromises();
    const drawer = document.body.querySelector('.drawer-panel');
    expect(drawer).not.toBeNull();
    expect(drawer?.textContent).toContain('[REDACTED]');

    const qInput = document.body.querySelector<HTMLInputElement>('[data-testid="archive-query-q-input"]');
    const lvlTrigger = document.body.querySelector<HTMLElement>('[data-testid="archive-query-level-select"]');
    expect(qInput).not.toBeNull();
    expect(lvlTrigger).not.toBeNull();
    if (qInput && lvlTrigger) {
      qInput.value = 'rejected';
      qInput.dispatchEvent(new Event('input'));
      lvlTrigger.click();
      await flushPromises();
      const errOpt = Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]')).find(
        (o) => o.textContent?.trim() === 'Error',
      );
      expect(errOpt).toBeDefined();
      errOpt?.click();
      await flushPromises();
    }
    await nextTick();
    document.body
      .querySelector<HTMLFormElement>('[data-testid="archive-query-form"]')
      ?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();

    const lastQuery = queryUrls.at(-1) ?? '';
    expect(lastQuery).toContain('q=rejected');
    expect(lastQuery).toContain('level=error');
    expect(document.body.querySelector('.redacted-chip')?.textContent).toBe('[REDACTED]');

    // Workspace switch resets archives & closes drawer immediately; viewer hides primary Ship CTA
    auth.setWorkspaceId(WS_B);
    await tabWrap.setProps({ workspaceId: WS_B, isOperatorOrHigher: false });
    await flushPromises();
    expect(document.body.querySelector('.drawer-panel')).toBeNull();
    expect(tabWrap.find('[data-testid="ship-archives-btn"]').exists()).toBe(false);
    expect(tabWrap.text()).toContain('No S3 Cold Log Archives');

    tabWrap.unmount();
  });

  it('Class 2 & 3: TraceWaterfallTab loads PG16 traces with 0 agents, TraceWaterfallDrawer renders proportional bars & attributes, and aborts on workspace switch', async () => {
    const auth = useAuthStore();
    auth.setSession('jwt-v', makeUser('viewer'));
    const router = createAppRouter(createMemoryHistory());
    await router.push('/logs?tab=traces');
    await router.isReady();

    const traceListUrls: string[] = [];
    let abortSeen: AbortSignal | undefined;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const ws = new Headers(init?.headers).get('X-Workspace-Id');
      if (url.includes(`/api/v1/logs/traces/${TRACE_1}`)) {
        return jsonRes({
          data: {
            trace_id: TRACE_1,
            started_at: '2026-12-01T11:55:00Z',
            total_duration_us: 10000,
            span_count: 3,
            spans: makeSpans(),
          },
          meta: { request_id: 'r-wf' },
        });
      }
      if (url.includes('/api/v1/logs/traces')) {
        abortSeen = init?.signal ?? undefined;
        traceListUrls.push(url);
        if (ws === WS_B) {
          return jsonRes({ data: [], meta: { request_id: 'r-tb', has_more: false } });
        }
        return jsonRes({
          data: [
            makeTraceSummary(),
            makeTraceSummary({
              trace_id: TRACE_2,
              root_span_name: 'ship_archives',
              http_method: 'POST',
              http_route: '/api/v1/logs/archives/ship',
              http_status: 503,
              status_code: 'error',
              duration_us: 850,
              span_count: 2,
            }),
          ],
          meta: { request_id: 'r-tl', has_more: false },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrap = mount(TraceWaterfallTab, {
      props: { workspaceId: WS_A },
      global: { plugins: [router] },
      attachTo: document.body,
    });
    await flushPromises();

    // Renders Metric Ledger + Trace rows even with 0 connected agents
    expect(wrap.text()).toContain('Traces Loaded');
    expect(wrap.text()).toContain('Error Traces');
    expect(wrap.text()).toContain('Max Duration');
    expect(wrap.text()).toContain('Total Spans');
    expect(wrap.text()).toContain('/api/v1/logs/archives');
    expect(wrap.text()).toContain('503');
    expect(wrap.text()).toContain('850 µs');

    // Filter by Error status + min_duration_ms + search route
    await wrap.find('[data-testid="trace-status-error"]').trigger('click');
    await wrap.find('[data-testid="trace-min-duration-input"]').setValue('10');
    await wrap.find('[data-testid="trace-search-input"]').setValue('ship');
    await wrap.find('[data-testid="trace-refresh-btn"]').trigger('click');
    await flushPromises();

    const filteredUrl = traceListUrls.at(-1) ?? '';
    expect(filteredUrl).toContain('status=error');
    expect(filteredUrl).toContain('min_duration_ms=10');
    expect(filteredUrl).toContain('q=ship');

    // Reset status back to All and click first trace row to open TraceWaterfallDrawer
    await wrap.find('[data-testid="trace-status-all"]').trigger('click');
    await flushPromises();
    await wrap.find(`[data-testid="trace-row-${TRACE_1}"]`).trigger('click');
    await flushPromises();

    const drawer = document.body.querySelector('.drawer-panel');
    expect(drawer).not.toBeNull();
    const bars = Array.from(
      document.body.querySelectorAll<HTMLElement>('[data-testid^="waterfall-bar-"]'),
    );
    expect(bars).toHaveLength(3);
    expect(bars[0].style.left).toBe('0%');
    expect(bars[0].style.width).toBe('100%');
    expect(bars[1].style.left).toBe('20%');
    expect(bars[1].style.width).toBe('60%');
    expect(bars[2].style.left).toBe('50%');
    expect(bars[2].style.width).toBe('1.5%');

    // Click span row to expand scrubbed attributes key-value table
    document.body
      .querySelector<HTMLButtonElement>('[data-testid="waterfall-span-0000000000000001"]')
      ?.click();
    await nextTick();
    expect(document.body.querySelector('.drawer-panel')?.textContent).toContain('req-001');
    expect(document.body.querySelector('.drawer-panel')?.textContent).toContain('[REDACTED]');

    // Workspace switch clears traces, closes drawer, and aborts previous signal on unmount
    auth.setWorkspaceId(WS_B);
    await wrap.setProps({ workspaceId: WS_B });
    await flushPromises();
    expect(document.body.querySelector('.drawer-panel')).toBeNull();
    expect(wrap.text()).toContain('No OpenTelemetry Traces Recorded');

    wrap.unmount();
    expect(abortSeen?.aborted).toBe(true);

    // Direct TraceWaterfallDrawer error state test
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      jsonRes({ error: { code: 'NOT_FOUND', message: 'trace not found', request_id: 'r-nf' } }, 404),
    );
    const errDrawer = mount(TraceWaterfallDrawer, {
      props: { open: true, traceId: TRACE_2, workspaceId: WS_A },
      attachTo: document.body,
    });
    await flushPromises();
    expect(document.body.querySelector('[role="alert"]')?.textContent).toContain('trace not found');
    errDrawer.unmount();
  });
});
