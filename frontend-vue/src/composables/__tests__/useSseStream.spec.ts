import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { defineComponent, h } from 'vue';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { ApiError } from '@/api/client';
import { GOVERNANCE_MODE, SOLO_DIRECT_CONFIRMATION_TOKEN } from '@/api/governance';
import { useAuthStore, type AuthUserProfile } from '@/stores/authStore';
import {
  DEFAULT_SSE_MAX_BYTES,
  DEFAULT_SSE_MAX_LINES,
  SSE_STREAM_STATE,
  STREAM_FD,
  useSseStream,
} from '@/composables/useSseStream';

const WS_A = 'aaaa1111-2222-4333-8444-555555555501';
const WS_B = 'aaaa1111-2222-4333-8444-555555555502';
const APR_ID = 'ffff1111-2222-4333-8444-555555555501';

function makeProfile(workspaceId = WS_A): AuthUserProfile {
  return {
    id: 'u-sse-1',
    email: 'ops@example.com',
    display_name: 'SSE Tester',
    role: 'admin',
    workspace_id: workspaceId,
    totp_enabled: false,
    is_superadmin: false,
    governance_mode: GOVERNANCE_MODE.SOLO_DEVOPS,
    active_admin_count: 1,
    require_mfa: false,
    workspaces: [
      {
        id: WS_A,
        slug: 'ws-a',
        name: 'Workspace A',
        role: 'admin',
        governance_mode: GOVERNANCE_MODE.SOLO_DEVOPS,
        active_admin_count: 1,
        require_mfa: false,
      },
      {
        id: WS_B,
        slug: 'ws-b',
        name: 'Workspace B',
        role: 'admin',
        governance_mode: GOVERNANCE_MODE.SOLO_DEVOPS,
        active_admin_count: 1,
        require_mfa: false,
      },
    ],
  };
}

function makeByteStream(chunks: Uint8Array[]): ReadableStream<Uint8Array> {
  let idx = 0;
  return new ReadableStream<Uint8Array>({
    pull(controller) {
      if (idx < chunks.length) {
        controller.enqueue(chunks[idx++]);
      } else {
        controller.close();
      }
    },
  });
}

function sseResponse(chunks: (string | Uint8Array)[], status = 200): Response {
  const enc = new TextEncoder();
  const bytes = chunks.map((c) => (typeof c === 'string' ? enc.encode(c) : c));
  return new Response(makeByteStream(bytes), {
    status,
    headers: { 'Content-Type': 'text/event-stream; charset=utf-8' },
  });
}

describe('useSseStream (3-Class Real-Boundary ReadableStream Matrix)', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    const auth = useAuthStore();
    auth.setSession('jwt-sse-initial', makeProfile(WS_A));
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('C1.1 parses multi-event packets, UTF-8 multi-byte splits across chunks, CRLF, keepalive comments, and sends workspace/auth/credentials headers', async () => {
    expect(DEFAULT_SSE_MAX_LINES).toBe(5000);
    expect(DEFAULT_SSE_MAX_BYTES).toBe(2 * 1024 * 1024);

    let capturedInit: RequestInit | undefined;
    let capturedHeaders: Headers | null = null;
    const enc = new TextEncoder();

    // Split a 4-byte emoji (🚀 = F0 9F 9A 80) and multi-byte Vietnamese across chunk boundaries
    const logEventBytes = enc.encode(
      'event: log\r\ndata: {"seq":2,"fd":"stdout","data":"Deploy 🚀 Tiếng Việt\\n"}\r\n\r\n',
    );
    const rocketStart = logEventBytes.indexOf(0xf0);
    expect(rocketStart).toBeGreaterThan(0);

    const chunk1 = enc.encode(
      ': keepalive\n\n' +
        'event: phase\ndata: {"seq":1,"phase":"clone","message":"Cloning repo"}\n\n',
    );
    const chunk2 = logEventBytes.slice(0, rocketStart + 2); // split right inside 🚀!
    const chunk3 = logEventBytes.slice(rocketStart + 2);
    const chunk4 = enc.encode(
      'event: log\ndata: {"seq":3,"fd":"stderr","data":"warn: "}\n\n' +
        'event: log\ndata: {"seq":4,"fd":"stderr","data":"retry 1\\n"}\n\n' +
        'event: progress\ndata: {"seq":5,"current":512,"total":1024,"label":"layer-abc: Downloading"}\n\n' +
        'event: done\ndata: {"seq":6,"exit_code":0,"summary_json":{"active_slot":"green","active_upstream_port":41234}}\n\n',
    );

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (_input, init) => {
      capturedInit = init;
      capturedHeaders = new Headers(init?.headers);
      return sseResponse([chunk1, chunk2, chunk3, chunk4]);
    });

    let stream!: ReturnType<typeof useSseStream>;
    const Host = defineComponent({
      setup() {
        stream = useSseStream();
        return () => h('div');
      },
    });
    const wrapper = mount(Host);

    const outcome = await stream.start({
      url: '/api/v1/deploy/apps/a1/releases/r1/stream',
      method: 'POST',
      body: { mode: 'security_only' },
      stepUpToken: SOLO_DIRECT_CONFIRMATION_TOKEN,
      approvalRequestId: APR_ID,
    });

    expect(outcome.status).toBe(SSE_STREAM_STATE.DONE);
    expect(capturedInit?.credentials).toBe('include');
    expect(capturedHeaders).not.toBeNull();
    const hdrs = capturedHeaders as unknown as Headers;
    expect(hdrs.get('Accept')).toBe('text/event-stream');
    expect(hdrs.get('X-Workspace-Id')).toBe(WS_A);
    expect(hdrs.get('Authorization')).toBe('Bearer jwt-sse-initial');
    expect(hdrs.get('X-Step-Up-Token')).toBeNull();
    expect(hdrs.get('X-Approval-Request-Id')).toBe(APR_ID);
    expect(hdrs.get('Content-Type')).toBe('application/json');

    expect(stream.state.value).toBe(SSE_STREAM_STATE.DONE);
    expect(stream.currentPhase.value).toBe('clone');
    expect(stream.phaseMessage.value).toBe('Cloning repo');
    expect(stream.phases.value).toHaveLength(1);
    expect(stream.lines.value.map((l) => [l.fd, l.text])).toEqual([
      [STREAM_FD.STDOUT, 'Deploy 🚀 Tiếng Việt'],
      [STREAM_FD.STDERR, 'warn: retry 1'],
    ]);
    expect(stream.progress.value).toEqual({
      seq: 5,
      current: 512,
      total: 1024,
      label: 'layer-abc: Downloading',
    });
    expect(stream.doneResult.value).toEqual({
      seq: 6,
      exit_code: 0,
      summary_json: { active_slot: 'green', active_upstream_port: 41234 },
    });

    wrapper.unmount();
  });

  it('C1.2 enforces bounded ring buffer eviction by maxLines and maxBytes preventing browser OOM', async () => {
    const events: string[] = [];
    for (let i = 1; i <= 12; i += 1) {
      events.push(
        `event: log\ndata: ${JSON.stringify({ seq: i, fd: 'stdout', data: `line-${String(i).padStart(2, '0')}-payload-1234567890\n` })}\n\n`,
      );
    }
    events.push('event: done\ndata: {"seq":13,"exit_code":0}\n\n');

    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(sseResponse(events));

    let stream!: ReturnType<typeof useSseStream>;
    const Host = defineComponent({
      setup() {
        stream = useSseStream({ maxLines: 5, maxBytes: 120 });
        return () => h('div');
      },
    });
    const wrapper = mount(Host);

    await stream.start({ url: '/api/v1/hosts/n1/journal/stream?unit=docker.service&follow=true' });

    expect(stream.lines.value.length).toBeLessThanOrEqual(5);
    expect(stream.totalBytes.value).toBeLessThanOrEqual(120);
    expect(stream.evictedLines.value).toBeGreaterThanOrEqual(7);
    expect(stream.lines.value[stream.lines.value.length - 1]?.text).toBe(
      'line-12-payload-1234567890',
    );
    wrapper.unmount();
  });

  it('C2.1 survives malformed JSON chunks, surfaces SSE error events, parses HTTP ApiError, refreshes 401 once, and falls back on non-SSE when allowed', async () => {
    // 1. Malformed JSON followed by valid log + SSE error event
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      sseResponse([
        'event: log\ndata: {not-valid-json\n\n',
        'event: log\ndata: {"seq":2,"fd":"system","data":"recovered line\\n"}\n\n',
        'event: error\ndata: {"seq":3,"code":"FORBIDDEN","message":"AGENT_ALLOW_CERTBOT is false"}\n\n',
      ]),
    );

    let stream!: ReturnType<typeof useSseStream>;
    const Host = defineComponent({
      setup() {
        stream = useSseStream();
        return () => h('div');
      },
    });
    const wrapper = mount(Host);

    const errOutcome = await stream.start({ url: '/api/v1/test/stream' });
    expect(errOutcome.status).toBe(SSE_STREAM_STATE.ERROR);
    expect(stream.lines.value.map((l) => l.text)).toEqual(['recovered line']);
    expect(stream.errorCode.value).toBe('FORBIDDEN');
    expect(stream.errorMessage.value).toBe('AGENT_ALLOW_CERTBOT is false');

    // 2. HTTP 409 JSON error envelope surfaces typed ApiError (does NOT fallback!)
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          error: {
            code: 'CONFLICT',
            message: 'another apt operation is running',
            request_id: 'req-409',
          },
        }),
        { status: 409, headers: { 'Content-Type': 'application/json' } },
      ),
    );
    const conflictOutcome = await stream.start({
      url: '/api/v1/hosts/n1/packages/upgrade/stream',
      method: 'POST',
      allowFallback: true,
    });
    expect(conflictOutcome.status).toBe(SSE_STREAM_STATE.ERROR);
    expect(stream.lastApiError.value).toBeInstanceOf(ApiError);
    expect(stream.lastApiError.value?.status).toBe(409);
    expect(stream.errorMessage.value).toContain('another apt operation is running');

    // 3. HTTP 200 application/json with allowFallback -> returns FALLBACK with parsed payload
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(
        JSON.stringify({ data: { id: 'img-1', repo_tags: ['nginx:1.27'] }, meta: { request_id: 'r1' } }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    );
    const fbOutcome = await stream.start({
      url: '/api/v1/workloads/docker/images/pull/stream',
      method: 'POST',
      allowFallback: true,
    });
    expect(fbOutcome.status).toBe(SSE_STREAM_STATE.FALLBACK);
    if (fbOutcome.status === SSE_STREAM_STATE.FALLBACK) {
      expect((fbOutcome.jsonPayload as { data?: { id?: string } })?.data?.id).toBe('img-1');
    }
    expect(stream.errorMessage.value).toBeNull();

    // 4. HTTP 401 TOKEN_EXPIRED triggers single-flight refresh and retries stream
    let streamAttempts = 0;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('/api/v1/auth/refresh')) {
        return new Response(
          JSON.stringify({ data: { access_token: 'jwt-refreshed' }, meta: { request_id: 'rf' } }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      streamAttempts += 1;
      if (streamAttempts === 1) {
        return new Response(
          JSON.stringify({ error: { code: 'TOKEN_EXPIRED', message: 'expired', request_id: 'e1' } }),
          { status: 401, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return sseResponse(['event: done\ndata: {"seq":1,"exit_code":0}\n\n']);
    });
    const refreshOutcome = await stream.start({ url: '/api/v1/deploy/apps/a1/releases/r2/stream' });
    expect(refreshOutcome.status).toBe(SSE_STREAM_STATE.DONE);
    expect(streamAttempts).toBe(2);

    wrapper.unmount();
  });

  it('C3.1 aborts active stream via stop(), workspace switch, and component unmount cleanly via AbortController', async () => {
    const signals: AbortSignal[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation((_input, init) => {
      if (init?.signal) signals.push(init.signal);
      return new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          reject(new DOMException('Aborted', 'AbortError'));
        });
      });
    });

    let stream!: ReturnType<typeof useSseStream>;
    const Host = defineComponent({
      setup() {
        stream = useSseStream();
        return () => h('div');
      },
    });
    const wrapper = mount(Host);

    // 1. Explicit stop() aborts signal
    const p1 = stream.start({ url: '/api/v1/hosts/n1/journal/stream?unit=kubelet.service&follow=true' });
    await flushPromises();
    expect(signals[0]?.aborted).toBe(false);
    stream.stop();
    const out1 = await p1;
    expect(signals[0]?.aborted).toBe(true);
    expect(out1.status).toBe(SSE_STREAM_STATE.CANCELLED);

    // 2. Workspace switch aborts active stream automatically
    const p2 = stream.start({ url: '/api/v1/hosts/n1/journal/stream?unit=kubelet.service&follow=true' });
    await flushPromises();
    expect(signals[1]?.aborted).toBe(false);
    const auth = useAuthStore();
    auth.setWorkspaceId(WS_B);
    await flushPromises();
    const out2 = await p2;
    expect(signals[1]?.aborted).toBe(true);
    expect(out2.status).toBe(SSE_STREAM_STATE.CANCELLED);

    // 3. Unmount aborts active stream automatically
    const p3 = stream.start({ url: '/api/v1/hosts/n1/journal/stream?unit=kubelet.service&follow=true' });
    await flushPromises();
    expect(signals[2]?.aborted).toBe(false);
    wrapper.unmount();
    const out3 = await p3;
    expect(signals[2]?.aborted).toBe(true);
    expect(out3.status).toBe(SSE_STREAM_STATE.CANCELLED);
  });

  it('C3.2 holds back trailing CR across chunk boundaries (split-CRLF) and cancels reader immediately on terminal done without flipping to ERROR', async () => {
    const enc = new TextEncoder();
    const chunks = [
      enc.encode('event: log\r'),
      enc.encode('\ndata: {"seq":1,"fd":"stdout","data":"split-crlf-ok"}\r'),
      enc.encode('\n\r'),
      enc.encode('\nevent: done\r'),
      enc.encode('\ndata: {"seq":2,"exit_code":0}\r\n\r\n'),
    ];
    let idx = 0;
    let pulledAfterDone = false;
    let readerCancelled = false;
    const streamBody = new ReadableStream<Uint8Array>(
      {
        pull(controller) {
          if (idx < chunks.length) {
            controller.enqueue(chunks[idx++]);
          } else {
            pulledAfterDone = true;
            controller.error(new Error('unexpected transport reset after done'));
          }
        },
        cancel() {
          readerCancelled = true;
        },
      },
      { highWaterMark: 0 },
    );
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(streamBody, {
        status: 200,
        headers: { 'Content-Type': 'text/event-stream; charset=utf-8' },
      }),
    );

    let stream!: ReturnType<typeof useSseStream>;
    const Host = defineComponent({
      setup() {
        stream = useSseStream();
        return () => h('div');
      },
    });
    const wrapper = mount(Host);

    const outcome = await stream.start({ url: '/api/v1/hosts/n1/scripts/r1/stream' });
    expect(outcome.status).toBe(SSE_STREAM_STATE.DONE);
    expect(stream.state.value).toBe(SSE_STREAM_STATE.DONE);
    expect(stream.errorMessage.value).toBeNull();
    expect(stream.lines.value.map((l) => l.text)).toEqual(['split-crlf-ok']);
    expect(pulledAfterDone).toBe(false);
    expect(readerCancelled).toBe(true);
    wrapper.unmount();
  });
});
