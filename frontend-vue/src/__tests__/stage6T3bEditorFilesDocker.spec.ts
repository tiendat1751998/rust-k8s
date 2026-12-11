import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import CodeEditor from '@/components/common/CodeEditor.vue';
import HostFileEditorModal from '@/components/hosts/HostFileEditorModal.vue';
import HostFileOpsModal, { HOST_FILE_OP_KIND } from '@/components/hosts/HostFileOpsModal.vue';
import HostFileSearchPanel from '@/components/hosts/HostFileSearchPanel.vue';
import HostFileUploadQueue from '@/components/hosts/HostFileUploadQueue.vue';
import ContainerLogsModal from '@/components/workloads/ContainerLogsModal.vue';
import DockerContainerStatsDrawer from '@/components/workloads/DockerContainerStatsDrawer.vue';
import RecreateContainerModal from '@/components/workloads/RecreateContainerModal.vue';
import ComposeStudioModal from '@/components/workloads/ComposeStudioModal.vue';
import DockerVolumeUsageDrawer from '@/components/workloads/DockerVolumeUsageDrawer.vue';
import DockerNetworkDetailDrawer from '@/components/workloads/DockerNetworkDetailDrawer.vue';
import WorkloadInspectorDrawer, { DRAWER_TAB } from '@/components/workloads/WorkloadInspectorDrawer.vue';
import K8sConfigMapEditorDrawer from '@/components/workloads/K8sConfigMapEditorDrawer.vue';
import HelmReleasesTab from '@/components/workloads/HelmReleasesTab.vue';
import {
  buildContainerExecWsUrl,
  buildRecreateContainerBindApprovalPayload,
  computeEnvOverridesSha256,
  DOCKER_RESTART_POLICY,
  DOCKER_STACK_KIND,
  isValidContainerExecUser,
} from '@/api/dockerOps';
import {
  decodeHostFileChunkUtf8,
  HOST_FILE_ENTRY_KIND,
  sha256HexBytes,
  type HostFileEntryDto,
} from '@/api/hostFiles';
import {
  ACTION_K8S_CONFIGMAP_UPDATE,
  buildK8sConfigMapApprovalPayload,
  computeConfigMapDataSha256,
  CONFIGMAP_UPDATE_MODE,
} from '@/api/k8sExtended';
import { WORKLOAD_KIND, WORKLOAD_RUNTIME, type DockerStackDto, type WorkloadSummary } from '@/api/workloads';
import { CODE_LANGUAGE } from '@/utils/codeTokenizer';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';

const TEST_WS_ID = '11111111-2222-3333-4444-555555555555';
const TEST_NODE_ID = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';
const TEST_CLUSTER_ID = '99999999-8888-7777-6666-555555555555';

function jsonRes(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function sseRes(events: Array<{ event: string; data: unknown }>): Response {
  const encoder = new TextEncoder();
  const payload = events
    .map((ev) => `event: ${ev.event}\ndata: ${JSON.stringify(ev.data)}\n\n`)
    .join('');
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(encoder.encode(payload));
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
    id: `${TEST_NODE_ID}:ctr1234567890ab`,
    name: 'api-gateway',
    kind: WORKLOAD_KIND.CONTAINER,
    runtime: WORKLOAD_RUNTIME.DOCKER,
    status: 'running',
    node_id: TEST_NODE_ID,
    node_name: 'edge-01',
    image: 'nginx:1.27-alpine',
    namespace: null,
    cluster_id: null,
    replicas_desired: null,
    replicas_ready: null,
    created_at: new Date().toISOString(),
    ...overrides,
  };
}

function makeK8sPod(overrides: Partial<WorkloadSummary> = {}): WorkloadSummary {
  return {
    id: 'pod:prod:web-0',
    name: 'web-0',
    kind: WORKLOAD_KIND.POD,
    runtime: WORKLOAD_RUNTIME.K8S,
    status: 'Running',
    node_id: null,
    node_name: 'k8s-worker-1',
    image: 'nginx:1.27',
    namespace: 'prod',
    cluster_id: TEST_CLUSTER_ID,
    replicas_desired: 1,
    replicas_ready: 1,
    created_at: new Date().toISOString(),
    ...overrides,
  };
}

function seedAdminAuth(): void {
  const auth = useAuthStore();
  auth.workspaceId = TEST_WS_ID;
  auth.user = {
    id: 'user-admin-1',
    email: 'admin@example.com',
    display_name: 'Admin',
    role: 'admin',
    workspace_id: TEST_WS_ID,
    totp_enabled: false,
    governance_mode: 'solo_devops',
    active_admin_count: 1,
    require_mfa: false,
    workspaces: [
      {
        id: TEST_WS_ID,
        name: 'Primary',
        slug: 'primary',
        role: 'admin',
        governance_mode: 'solo_devops',
        active_admin_count: 1,
        require_mfa: false,
      },
    ],
  };
  const app = useAppStore();
  vi.spyOn(app, 'requestStepUp').mockResolvedValue('verified-stepup-proof');
}

function setTeamFourEyesMode(): void {
  const auth = useAuthStore();
  if (!auth.user) return;
  auth.user.governance_mode = 'team_four_eyes';
  auth.user.active_admin_count = 2;
  if (auth.user.workspaces?.[0]) {
    auth.user.workspaces[0].governance_mode = 'team_four_eyes';
    auth.user.workspaces[0].active_admin_count = 2;
  }
}

describe('Stage 6 Track 3B Wave 3B-3 — CodeEditor, Host File Manager, Docker/Compose & K8s ConfigMaps', () => {
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    setActivePinia(createPinia());
    seedAdminAuth();
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    vi.restoreAllMocks();
  });

  describe('1. Zero-Dependency CSP-Safe CodeEditor.vue', () => {
    it('supports v-model edit, Tab/Shift+Tab indent, Ctrl+F find count, Ctrl+S emit, and injects zero runtime <style>', async () => {
      const styleCountBefore = document.head.querySelectorAll('style').length;
      const wrapper = mount(CodeEditor, {
        props: {
          modelValue: 'services:\n  web:\n    image: nginx\n  api:\n    image: nginx',
          language: CODE_LANGUAGE.YAML,
          textareaTestId: 'unit-code-ta',
        },
      });
      await flushPromises();

      expect(wrapper.find('[data-testid="code-editor-lang-badge"]').text()).toBe('YAML');

      const ta = wrapper.find('[data-testid="unit-code-ta"]');
      const el = ta.element as HTMLTextAreaElement;

      // Tab indent at start of line
      el.setSelectionRange(0, 0);
      await ta.trigger('keydown', { key: 'Tab' });
      const afterTab = wrapper.emitted('update:modelValue')?.[0]?.[0] as string;
      expect(afterTab.startsWith('  services:')).toBe(true);

      // Update prop & verify Shift+Tab outdents
      await wrapper.setProps({ modelValue: afterTab });
      el.setSelectionRange(2, 2);
      await ta.trigger('keydown', { key: 'Tab', shiftKey: true });
      const afterOutdent = wrapper.emitted('update:modelValue')?.[1]?.[0] as string;
      expect(afterOutdent.startsWith('services:')).toBe(true);

      // Ctrl+F opens inline find bar and shows live match count
      await ta.trigger('keydown', { key: 'f', ctrlKey: true });
      await flushPromises();
      expect(wrapper.find('[data-testid="code-editor-find-bar"]').exists()).toBe(true);
      await wrapper.find('[data-testid="code-editor-find-input"]').setValue('nginx');
      await flushPromises();
      expect(wrapper.find('[data-testid="code-editor-find-count"]').text()).toBe('1 / 2');
      await wrapper.find('[data-testid="code-editor-find-next"]').trigger('click');
      expect(wrapper.find('[data-testid="code-editor-find-count"]').text()).toBe('2 / 2');

      // Ctrl+S emits save
      await ta.trigger('keydown', { key: 's', ctrlKey: true });
      expect(wrapper.emitted('save')).toHaveLength(1);

      // Zero runtime <style> elements injected
      expect(document.head.querySelectorAll('style').length).toBe(styleCountBefore);
      wrapper.unmount();
    });

    it('registers and cleans up CSS.highlights ranges cleanly when Highlight API is present', async () => {
      const store = new Map<string, unknown>();
      class FakeHighlight {
        ranges: AbstractRange[];
        constructor(...ranges: AbstractRange[]) {
          this.ranges = ranges;
        }
      }
      const origCss = (globalThis as Record<string, unknown>).CSS;
      const origHighlight = (globalThis as Record<string, unknown>).Highlight;
      (globalThis as Record<string, unknown>).CSS = { highlights: store };
      (globalThis as Record<string, unknown>).Highlight = FakeHighlight;

      const rafSpy = vi.spyOn(window, 'requestAnimationFrame').mockImplementation((cb) => {
        cb(0);
        return 1;
      });
      try {
        const wrapper = mount(CodeEditor, {
          props: {
            modelValue: '# header\nserver:\n  port: 8080\n',
            language: CODE_LANGUAGE.YAML,
          },
        });
        await flushPromises();
        expect(store.has('code-comment')).toBe(true);
        expect(store.has('code-key')).toBe(true);
        expect(store.has('code-number')).toBe(true);

        wrapper.unmount();
        expect(store.size).toBe(0);
      } finally {
        rafSpy.mockRestore();
        (globalThis as Record<string, unknown>).CSS = origCss;
        (globalThis as Record<string, unknown>).Highlight = origHighlight;
      }
    });
  });

  describe('2. Complete Host File Manager UI', () => {
    const sampleEntry: HostFileEntryDto = {
      name: 'app.conf',
      path: '/etc/app.conf',
      kind: HOST_FILE_ENTRY_KIND.FILE,
      size_bytes: 512,
      mode: 0o644,
      mode_octal: '0644',
      uid: 0,
      gid: 0,
      owner: 'root',
      group: 'root',
      modified_at: new Date().toISOString(),
      is_symlink: false,
      symlink_target: null,
    };

    it('creates a new file via write_host_file and emits created-file to open in CodeEditor', async () => {
      const fetchMock = vi.fn().mockResolvedValue(
        jsonRes({
          data: {
            path: '/etc/new-app.yaml',
            bytes_written: 12,
            sha256: 'abc123',
            mode: 0o644,
            mode_octal: '0644',
          },
        }),
      );
      globalThis.fetch = fetchMock as unknown as typeof fetch;

      const wrapper = mount(HostFileOpsModal, {
        props: {
          op: HOST_FILE_OP_KIND.NEW_FILE,
          nodeId: TEST_NODE_ID,
          hostname: 'edge-01',
          currentPath: '/etc',
        },
        global: { stubs: { teleport: true } },
      });
      await flushPromises();

      await wrapper.find('[data-testid="file-ops-new-name-input"]').setValue('new-app.yaml');
      await wrapper.find('[data-testid="file-ops-new-content-input"]').setValue('port: 8080\n');
      await flushPromises();
      await wrapper.find('[data-testid="file-ops-submit-btn"]').trigger('click');
      await flushPromises();

      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(String(fetchMock.mock.calls[0][0])).toContain(`/api/v1/hosts/${TEST_NODE_ID}/files/content`);
      expect(wrapper.emitted('created-file')?.[0]).toEqual(['/etc/new-app.yaml']);
      wrapper.unmount();
    });

    it('handles Move, Copy, Chmod (0644 allowed vs 0777 rejected), Compress & Extract payloads', async () => {
      const calls: Array<{ url: string; body: Record<string, unknown> }> = [];
      globalThis.fetch = vi.fn().mockImplementation((url: string, init?: RequestInit) => {
        const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
        calls.push({ url, body });
        if (url.endsWith('/files/move')) {
          return Promise.resolve(jsonRes({ data: { src_path: '/etc/app.conf', dst_path: '/etc/app2.conf', entry_kind: 'file' } }));
        }
        if (url.endsWith('/files/copy')) {
          return Promise.resolve(jsonRes({ data: { src_path: '/etc/app.conf', dst_path: '/etc/app.bak.conf', entries_copied: 1, bytes_copied: 512 } }));
        }
        if (url.endsWith('/files/chmod')) {
          return Promise.resolve(jsonRes({ data: { path: '/etc/app.conf', mode: 0o644, mode_octal: '0644' } }));
        }
        if (url.endsWith('/files/compress')) {
          return Promise.resolve(jsonRes({ data: { archive_path: '/etc/bundle.tar.gz', entries_archived: 2, uncompressed_bytes: 1000, compressed_bytes: 300, sha256: 'deadbeef' } }));
        }
        return Promise.resolve(jsonRes({ data: { archive_path: '/etc/bundle.tar.gz', destination_dir: '/tmp/out', entries_extracted: 2, bytes_extracted: 1000, skipped_existing: 0 } }));
      }) as unknown as typeof fetch;

      // Move
      const moveWrap = mount(HostFileOpsModal, {
        props: { op: HOST_FILE_OP_KIND.MOVE, nodeId: TEST_NODE_ID, hostname: 'edge-01', currentPath: '/etc', targetEntry: sampleEntry },
        global: { stubs: { teleport: true } },
      });
      await moveWrap.find('[data-testid="file-ops-dst-path-input"]').setValue('/etc/app2.conf');
      await moveWrap.find('[data-testid="file-ops-submit-btn"]').trigger('click');
      await flushPromises();
      expect(calls[0].url).toContain('/files/move');
      expect(calls[0].body).toEqual({ src_path: '/etc/app.conf', dst_path: '/etc/app2.conf', overwrite: false });
      moveWrap.unmount();

      // Copy
      const copyWrap = mount(HostFileOpsModal, {
        props: { op: HOST_FILE_OP_KIND.COPY, nodeId: TEST_NODE_ID, hostname: 'edge-01', currentPath: '/etc', targetEntry: sampleEntry },
        global: { stubs: { teleport: true } },
      });
      await copyWrap.find('[data-testid="file-ops-dst-path-input"]').setValue('/etc/app.bak.conf');
      await copyWrap.find('[data-testid="file-ops-submit-btn"]').trigger('click');
      await flushPromises();
      expect(calls[1].url).toContain('/files/copy');
      expect(calls[1].body).toEqual({ src_path: '/etc/app.conf', dst_path: '/etc/app.bak.conf', recursive: false, overwrite: false });
      copyWrap.unmount();

      // Chmod: rejects 0777, allows 0644
      const chmodWrap = mount(HostFileOpsModal, {
        props: { op: HOST_FILE_OP_KIND.CHMOD, nodeId: TEST_NODE_ID, hostname: 'edge-01', currentPath: '/etc', targetEntry: sampleEntry },
        global: { stubs: { teleport: true } },
      });
      await chmodWrap.find('[data-testid="file-ops-chmod-input"]').setValue('0777');
      await flushPromises();
      expect(chmodWrap.find('[data-testid="file-ops-validation-error"]').text()).toContain('world-writable');
      expect((chmodWrap.find('[data-testid="file-ops-submit-btn"]').element as HTMLButtonElement).disabled).toBe(true);

      await chmodWrap.find('[data-testid="file-ops-chmod-input"]').setValue('0644');
      await flushPromises();
      expect(chmodWrap.find('[data-testid="file-ops-validation-error"]').exists()).toBe(false);
      await chmodWrap.find('[data-testid="file-ops-submit-btn"]').trigger('click');
      await flushPromises();
      expect(calls[2].url).toContain('/files/chmod');
      expect(calls[2].body).toEqual({ path: '/etc/app.conf', mode: 0o644 });
      chmodWrap.unmount();

      // Compress rejects non-.tar.gz, accepts .tar.gz
      const compWrap = mount(HostFileOpsModal, {
        props: {
          op: HOST_FILE_OP_KIND.COMPRESS,
          nodeId: TEST_NODE_ID,
          hostname: 'edge-01',
          currentPath: '/etc',
          selectedPaths: ['/etc/app.conf', '/etc/nginx.conf'],
        },
        global: { stubs: { teleport: true } },
      });
      await compWrap.find('[data-testid="file-ops-archive-path-input"]').setValue('/etc/bad.zip');
      expect(compWrap.find('[data-testid="file-ops-validation-error"]').text()).toContain('.tar.gz');
      await compWrap.find('[data-testid="file-ops-archive-path-input"]').setValue('/etc/bundle.tar.gz');
      await compWrap.find('[data-testid="file-ops-submit-btn"]').trigger('click');
      await flushPromises();
      expect(calls[3].url).toContain('/files/compress');
      expect(calls[3].body.source_paths).toEqual(['/etc/app.conf', '/etc/nginx.conf']);
      compWrap.unmount();

      // Extract
      const archiveEntry: HostFileEntryDto = { ...sampleEntry, name: 'bundle.tar.gz', path: '/etc/bundle.tar.gz' };
      const extWrap = mount(HostFileOpsModal, {
        props: { op: HOST_FILE_OP_KIND.EXTRACT, nodeId: TEST_NODE_ID, hostname: 'edge-01', currentPath: '/etc', targetEntry: archiveEntry },
        global: { stubs: { teleport: true } },
      });
      await extWrap.find('[data-testid="file-ops-extract-dest-input"]').setValue('/tmp/out');
      await extWrap.find('[data-testid="file-ops-submit-btn"]').trigger('click');
      await flushPromises();
      expect(calls[4].url).toContain('/files/extract');
      expect(calls[4].body).toEqual({ archive_path: '/etc/bundle.tar.gz', destination_dir: '/tmp/out', overwrite: false });
      extWrap.unmount();
    });

    it('renders recursive search hits with [REDACTED] chips and 1-click open', async () => {
      globalThis.fetch = vi.fn().mockResolvedValue(
        jsonRes({
          data: {
            root_path: '/etc',
            hits: [
              {
                path: '/etc/nginx/nginx.conf',
                name: 'nginx.conf',
                kind: 'file',
                size_bytes: 1024,
                line_number: 18,
                snippet: 'proxy_set_header Authorization [REDACTED];',
              },
            ],
            visited_entries: 42,
            truncated: false,
            timed_out: false,
            duration_ms: 14,
          },
        }),
      ) as unknown as typeof fetch;

      const wrapper = mount(HostFileSearchPanel, {
        props: { nodeId: TEST_NODE_ID, rootPath: '/etc', workspaceId: TEST_WS_ID },
      });
      await wrapper.find('[data-testid="files-recursive-content-input"]').setValue('proxy_set_header');
      await wrapper.find('form').trigger('submit');
      await flushPromises();

      expect(wrapper.findAll('[data-testid="files-search-hit"]')).toHaveLength(1);
      expect(wrapper.find('[data-testid="search-redacted-chip"]').text()).toBe('[REDACTED]');
      await wrapper.find('[data-testid="files-search-hit-open-btn"]').trigger('click');
      expect(wrapper.emitted('open-hit')?.[0]?.[0]).toMatchObject({ path: '/etc/nginx/nginx.conf' });
      wrapper.unmount();
    });

    it('queues multiple files sequentially and supports cancel in HostFileUploadQueue', async () => {
      const fetchMock = vi.fn().mockResolvedValue(
        jsonRes({ data: { path: '/etc/a.conf', bytes_written: 4, sha256: '111', mode: 0o644, mode_octal: '0644' } }),
      );
      globalThis.fetch = fetchMock as unknown as typeof fetch;

      const wrapper = mount(HostFileUploadQueue, {
        props: { nodeId: TEST_NODE_ID, hostname: 'edge-01', currentPath: '/etc', workspaceId: TEST_WS_ID },
      });
      const f1 = new File(['abc1'], 'a.conf', { type: 'text/plain' });
      const f2 = new File(['abc2'], 'b.conf', { type: 'text/plain' });
      (wrapper.vm as unknown as { enqueueFiles: (files: File[]) => void }).enqueueFiles([f1, f2]);
      await flushPromises();
      expect(wrapper.findAll('[data-testid="files-upload-queue-item"]')).toHaveLength(2);

      // Cancel second file before starting queue
      const cancelBtns = wrapper.findAll('[data-testid="files-upload-item-cancel-btn"]');
      await cancelBtns[1].trigger('click');

      await wrapper.find('[data-testid="files-upload-start-queue-btn"]').trigger('click');
      await flushPromises();
      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(String(fetchMock.mock.calls[0][0])).toContain('/files/upload?');
      expect(wrapper.emitted('batch-complete')?.[0]).toEqual([1]);
      wrapper.unmount();
    });

    it('acquires a fresh per-file Step-Up token for each upload when TOTP is enabled', async () => {
      const auth = useAuthStore();
      if (auth.user) {
        auth.user.totp_enabled = true;
      }
      const app = useAppStore();
      const stepUpSpy = vi
        .spyOn(app, 'requestStepUp')
        .mockResolvedValueOnce('stepup-tok-1')
        .mockResolvedValueOnce('stepup-tok-2');

      const seenTokens: Array<string | null> = [];
      globalThis.fetch = vi.fn().mockImplementation((_url: string, init?: RequestInit) => {
        const hdrs = new Headers(init?.headers);
        seenTokens.push(hdrs.get('X-Step-Up-Token'));
        return Promise.resolve(
          jsonRes({ data: { path: '/etc/f.conf', bytes_written: 4, sha256: '111', mode: 0o644, mode_octal: '0644' } }),
        );
      }) as unknown as typeof fetch;

      const wrapper = mount(HostFileUploadQueue, {
        props: { nodeId: TEST_NODE_ID, hostname: 'edge-01', currentPath: '/etc', workspaceId: TEST_WS_ID },
      });
      const f1 = new File(['one!'], 'one.conf', { type: 'text/plain' });
      const f2 = new File(['two!'], 'two.conf', { type: 'text/plain' });
      (wrapper.vm as unknown as { enqueueFiles: (files: File[]) => void }).enqueueFiles([f1, f2]);
      await flushPromises();

      await wrapper.find('[data-testid="files-upload-start-queue-btn"]').trigger('click');
      await flushPromises();

      expect(stepUpSpy).toHaveBeenCalledTimes(2);
      expect(seenTokens).toEqual(['stepup-tok-1', 'stepup-tok-2']);
      expect(wrapper.emitted('batch-complete')?.[0]).toEqual([2]);
      wrapper.unmount();
    });

    it('falls back to from_end=true tail pager for >16 MiB files and strips leading UTF-8 continuation bytes', async () => {
      // Mid-file chunk starting on trailing UTF-8 continuation bytes (0xA9 from U+00E9 'é') + "ok"
      const contB64 = globalThis.btoa(String.fromCharCode(0xa9, 0x6f, 0x6b));
      expect(
        decodeHostFileChunkUtf8({
          path: '/var/log/big.log',
          offset: 100,
          data_b64: contB64,
          bytes_read: 3,
          total_size: 25 * 1024 * 1024,
          sha256: 's',
          is_binary: false,
          eof: false,
          mode: 0o644,
          mode_octal: '0644',
        }),
      ).toBe('ok');

      const total25M = 25 * 1024 * 1024;
      const chunkLen = 65_536;
      const readUrls: string[] = [];
      globalThis.fetch = vi.fn().mockImplementation((url: string) => {
        readUrls.push(url);
        const parsed = new URL(url, 'http://localhost');
        const reqOffset = Number(parsed.searchParams.get('offset') ?? '0');
        const reqFromEnd = parsed.searchParams.get('from_end') === 'true';
        const windowEnd = reqFromEnd ? total25M - reqOffset : reqOffset + chunkLen;
        const startOffset = Math.max(0, windowEnd - chunkLen);
        return Promise.resolve(
          jsonRes({
            data: {
              path: '/var/log/huge25m.log',
              offset: startOffset,
              data_b64: globalThis.btoa(reqOffset === 0 ? 'tail-eof-line\n' : 'older-chunk-line\n'),
              bytes_read: chunkLen,
              total_size: total25M,
              sha256: 'sha25m',
              is_binary: false,
              eof: reqOffset === 0,
              mode: 0o644,
              mode_octal: '0644',
            },
          }),
        );
      }) as unknown as typeof fetch;

      const wrapper = mount(HostFileEditorModal, {
        props: {
          open: true,
          nodeId: TEST_NODE_ID,
          hostname: 'edge-01',
          filePath: '/var/log/huge25m.log',
          fileSizeBytes: total25M,
        },
        global: { stubs: { teleport: true } },
      });
      await flushPromises();

      // Skipped /files/content and loaded tail chunk directly via from_end=true&offset=0&length=65536
      expect(readUrls[0]).toContain('/files/read?');
      expect(readUrls[0]).toContain('offset=0');
      expect(readUrls[0]).toContain('length=65536');
      expect(readUrls[0]).toContain('from_end=true');
      expect(wrapper.find('[data-testid="file-editor-chunk-pager"]').exists()).toBe(true);

      // Prev chunk uses from_end=true with offset = total_size - chunkStartOffset (= 65536)
      await wrapper.find('[data-testid="file-editor-chunk-prev"]').trigger('click');
      await flushPromises();
      expect(readUrls[1]).toContain('from_end=true');
      expect(readUrls[1]).toContain('offset=65536');

      // Start button on >16 MiB file MUST use from_end=true with offset = total_size - chunkLen
      await wrapper.find('[data-testid="file-editor-chunk-start"]').trigger('click');
      await flushPromises();
      expect(readUrls[2]).toContain('from_end=true');
      expect(readUrls[2]).toContain(`offset=${total25M - chunkLen}`);
      expect(readUrls[2]).toContain('length=65536');
      wrapper.unmount();
    });

    it('loads >2MiB tail chunk via from_end=true in HostFileEditorModal', async () => {
      const urls: string[] = [];
      globalThis.fetch = vi.fn().mockImplementation((url: string) => {
        urls.push(url);
        if (url.includes('/files/content')) {
          return Promise.resolve(
            jsonRes({
              data: {
                path: '/var/log/huge.log',
                content_utf8: 'head line 1\n',
                is_binary: false,
                size_bytes: 5 * 1024 * 1024,
                sha256: 'headsha',
                mode: 0o644,
                mode_octal: '0644',
                truncated: true,
              },
            }),
          );
        }
        return Promise.resolve(
          jsonRes({
            data: {
              path: '/var/log/huge.log',
              offset: 4 * 1024 * 1024,
              data_b64: globalThis.btoa('tail line 9999\n'),
              bytes_read: 15,
              total_size: 5 * 1024 * 1024,
              sha256: 'tailsha',
              is_binary: false,
              eof: true,
              mode: 0o644,
              mode_octal: '0644',
            },
          }),
        );
      }) as unknown as typeof fetch;

      const wrapper = mount(HostFileEditorModal, {
        props: {
          open: true,
          nodeId: TEST_NODE_ID,
          hostname: 'edge-01',
          filePath: '/var/log/huge.log',
        },
        global: { stubs: { teleport: true } },
      });
      await flushPromises();

      expect(wrapper.find('[data-testid="file-editor-chunk-pager"]').exists()).toBe(true);
      await wrapper.find('[data-testid="file-editor-chunk-tail"]').trigger('click');
      await flushPromises();

      expect(urls.some((u) => u.includes('/files/read?') && u.includes('from_end=true'))).toBe(true);
      const ta = wrapper.find('[data-testid="file-editor-textarea"]').element as HTMLTextAreaElement;
      expect(ta.value).toContain('tail line 9999');
      wrapper.unmount();
    });
  });

  describe('3. Full Docker / Compose Workbench UI', () => {
    it('streams live docker logs -f via SSE in ContainerLogsModal with timestamps and follow controls', async () => {
      const requestedUrls: string[] = [];
      globalThis.fetch = vi.fn().mockImplementation((url: string) => {
        requestedUrls.push(url);
        if (url.includes('/logs/stream')) {
          return Promise.resolve(
            sseRes([
              { event: 'log', data: { seq: 1, fd: 'stdout', data: '2026-12-11T01:00:00Z ready\n' } },
              { event: 'done', data: { seq: 2, exit_code: 0 } },
            ]),
          );
        }
        return Promise.resolve(jsonRes({ data: { lines: ['snapshot line'], truncated: false } }));
      }) as unknown as typeof fetch;

      const wrapper = mount(ContainerLogsModal, {
        props: { open: true, workload: makeDockerWorkload(), initialLive: true },
        global: { stubs: { teleport: true } },
      });
      await flushPromises();

      expect(
        requestedUrls.some(
          (u) =>
            u.includes('/logs/stream?') &&
            u.includes('tail=200') &&
            u.includes('timestamps=true') &&
            u.includes('follow=true'),
        ),
      ).toBe(true);
      expect(wrapper.find('[data-testid="container-live-logs-terminal"]').text()).toContain('ready');
      wrapper.unmount();
    });

    it('renders live container stats and executes Pause / Unpause in DockerContainerStatsDrawer', async () => {
      const calls: string[] = [];
      let paused = false;
      globalThis.fetch = vi.fn().mockImplementation((url: string) => {
        calls.push(url);
        if (url.includes('/pause')) {
          paused = true;
          return Promise.resolve(jsonRes({ data: { container_id: 'ctr123', status: 'paused' } }));
        }
        if (url.includes('/unpause')) {
          paused = false;
          return Promise.resolve(jsonRes({ data: { container_id: 'ctr123', status: 'running' } }));
        }
        return Promise.resolve(
          jsonRes({
            data: {
              container_id: 'ctr123',
              name: 'api-gateway',
              image: 'nginx:1.27-alpine',
              state: paused ? 'paused' : 'running',
              cpu_pct: 23.4,
              mem_usage_bytes: 128 * 1024 * 1024,
              mem_limit_bytes: 512 * 1024 * 1024,
              net_rx_bytes: 4096,
              net_tx_bytes: 8192,
              block_read_bytes: 1024,
              block_write_bytes: 2048,
              pids: 17,
            },
          }),
        );
      }) as unknown as typeof fetch;

      const wrapper = mount(DockerContainerStatsDrawer, {
        props: { open: true, workload: makeDockerWorkload(), canOperate: true },
        global: { stubs: { teleport: true } },
      });
      await flushPromises();

      expect(wrapper.find('[data-testid="container-stats-cpu-card"]').text()).toContain('23.4%');
      expect(wrapper.find('[data-testid="container-stats-pids-card"]').text()).toContain('17');

      await wrapper.find('[data-testid="container-stats-pause-btn"]').trigger('click');
      await flushPromises();
      expect(calls.some((u) => u.includes('/pause'))).toBe(true);

      await wrapper.find('[data-testid="container-stats-unpause-btn"]').trigger('click');
      await flushPromises();
      expect(calls.some((u) => u.includes('/unpause'))).toBe(true);
      wrapper.unmount();
    });

    it('submits env_overrides, privileged port_bindings, restart_policy, memory_mb & cpu_millicores in RecreateContainerModal', async () => {
      let submittedBody: Record<string, unknown> | null = null;
      globalThis.fetch = vi.fn().mockImplementation((_url: string, init?: RequestInit) => {
        submittedBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        return Promise.resolve(
          jsonRes({
            data: {
              old_container_id: 'ctr123',
              new_container_id: 'ctr999',
              name: 'api-gateway',
              image: 'nginx:1.28-alpine',
              recreated: true,
              rolled_back: false,
              was_running: true,
              warnings: [],
            },
          }),
        );
      }) as unknown as typeof fetch;

      const wrapper = mount(RecreateContainerModal, {
        props: { open: true, workload: makeDockerWorkload(), registries: [] },
        global: { stubs: { teleport: true } },
      });
      await flushPromises();

      await wrapper.find('[data-testid="recreate-restart-policy-select"]').setValue(DOCKER_RESTART_POLICY.UNLESS_STOPPED);
      await wrapper.find('[data-testid="recreate-memory-mb-input"]').setValue('512');
      await wrapper.find('[data-testid="recreate-cpu-millicores-input"]').setValue('1500');

      await wrapper.find('[data-testid="recreate-add-env-btn"]').trigger('click');
      await wrapper.find('[data-testid="recreate-env-key-0"]').setValue('LOG_LEVEL');
      await wrapper.find('[data-testid="recreate-env-val-0"]').setValue('debug');

      await wrapper.find('[data-testid="recreate-add-port-btn"]').trigger('click');
      await wrapper.find('[data-testid="recreate-port-host-0"]').setValue('80');
      await wrapper.find('[data-testid="recreate-port-container-0"]').setValue('8080');
      await flushPromises();

      // Privileged port hint appears & blocks submit until confirmed
      expect(wrapper.find('[data-testid="recreate-priv-port-hint"]').exists()).toBe(true);
      await wrapper.find('[data-testid="recreate-ctr-form"]').trigger('submit');
      await flushPromises();
      expect(submittedBody).toBeNull();
      expect(wrapper.find('[data-testid="recreate-ctr-error"]').text()).toContain('privileged host ports');

      await wrapper.find('[data-testid="recreate-allow-priv-ports-checkbox"]').setValue(true);
      await wrapper.find('[data-testid="recreate-ctr-form"]').trigger('submit');
      await flushPromises();

      expect(submittedBody).toMatchObject({
        restart_policy: 'unless_stopped',
        memory_mb: 512,
        cpu_millicores: 1500,
        allow_privileged_ports: true,
        env_overrides: [{ key: 'LOG_LEVEL', value: 'debug' }],
        port_bindings: [{ host_port: 80, container_port: 8080, protocol: 'tcp' }],
      });
      wrapper.unmount();
    });

    it('triggers 4-Eyes canonical hash (incl. env_overrides_sha256 tuple sort, insertion-order keys & privileged ports) on RecreateContainerModal', async () => {
      // Tuple sort before '=': ASCII '-' (45) < '=' (61), so sorting formatted lines would put APP-ENV before APP;
      // sorting (key, value) tuples puts APP before APP-ENV (matching Rust pairs.sort_unstable() 1:1).
      const tupleSha = await computeEnvOverridesSha256([
        { key: 'APP-ENV', value: 'prod' },
        { key: 'APP', value: 'web' },
      ]);
      const expectedTupleSha = await sha256HexBytes('APP=web\nAPP-ENV=prod\n');
      expect(tupleSha).toBe(expectedTupleSha);

      const expectedSha = await computeEnvOverridesSha256([
        { key: 'Z_KEY', value: 'last' },
        { key: 'A_KEY', value: 'first' },
      ]);
      const directSha = await sha256HexBytes('A_KEY=first\nZ_KEY=last\n');
      expect(expectedSha).toBe(directSha);

      const canonicalPayload = buildRecreateContainerBindApprovalPayload({
        nodeId: TEST_NODE_ID,
        containerId: 'ctr1234567890ab',
        newImage: 'nginx:1.27-alpine',
        pullImage: true,
        stopTimeoutSecs: 10,
        registryId: null,
        allowBindMounts: false,
        allowPrivilegedPorts: true,
        envOverrideKeys: ['Z_KEY', 'A_KEY'],
        envOverridesSha256: expectedSha,
        portBindings: [{ host_port: 80, container_port: 8080, protocol: 'tcp' }],
        restartPolicy: DOCKER_RESTART_POLICY.ALWAYS,
        memoryMb: 256,
        cpuMillicores: 1000,
      });
      expect(canonicalPayload).toEqual({
        node_id: TEST_NODE_ID,
        container_id: 'ctr1234567890ab',
        new_image: 'nginx:1.27-alpine',
        pull_image: true,
        stop_timeout_secs: 10,
        registry_id: null,
        allow_bind_mounts: false,
        allow_privileged_ports: true,
        env_override_keys: ['Z_KEY', 'A_KEY'],
        env_overrides_sha256: directSha,
        port_bindings: [{ host_port: 80, container_port: 8080, protocol: 'tcp' }],
        restart_policy: 'always',
        memory_mb: 256,
        cpu_millicores: 1000,
      });

      setTeamFourEyesMode();
      const wrapper = mount(RecreateContainerModal, {
        props: { open: true, workload: makeDockerWorkload(), registries: [], requireFourEyes: true },
        global: { stubs: { teleport: true } },
      });
      await flushPromises();
      expect(wrapper.find('[data-testid="recreate-approval-input"]').exists()).toBe(false);

      await wrapper.find('[data-testid="recreate-add-port-btn"]').trigger('click');
      await wrapper.find('[data-testid="recreate-port-host-0"]').setValue('80');
      await wrapper.find('[data-testid="recreate-port-container-0"]').setValue('8080');
      await flushPromises();

      // Privileged port (<1024) activates FourEyesApprovalBar, but Queue Request stays disabled until allowPrivilegedPorts is confirmed
      expect(wrapper.find('[data-testid="recreate-approval-input"]').exists()).toBe(true);
      const queueBtn = wrapper.find('[data-testid="four-eyes-request-btn"]');
      expect((queueBtn.element as HTMLButtonElement).disabled).toBe(true);

      await wrapper.find('[data-testid="recreate-allow-priv-ports-checkbox"]').setValue(true);
      await flushPromises();
      expect((wrapper.find('[data-testid="four-eyes-request-btn"]').element as HTMLButtonElement).disabled).toBe(false);
      wrapper.unmount();
    });

    it('validates and forwards Container Exec --user selector in WS URL and WorkloadInspectorDrawer', async () => {
      expect(isValidContainerExecUser('root')).toBe(true);
      expect(isValidContainerExecUser('1000:1000')).toBe(true);
      expect(isValidContainerExecUser('-root')).toBe(false);
      expect(isValidContainerExecUser('../etc')).toBe(false);

      const wsUrl = buildContainerExecWsUrl({
        workspaceId: TEST_WS_ID,
        containerId: 'ctr123',
        nodeId: TEST_NODE_ID,
        user: '1000:1000',
      });
      expect(wsUrl).toContain('user=1000%3A1000');

      globalThis.fetch = vi.fn().mockResolvedValue(
        jsonRes({ data: { status: 'running', env: [], masked_manifest: {}, events: [] } }),
      ) as unknown as typeof fetch;

      const wrapper = mount(WorkloadInspectorDrawer, {
        props: { open: true, workload: makeDockerWorkload(), isOperatorOrHigher: true },
        global: { stubs: { teleport: true, RouterLink: { template: '<a><slot /></a>' } } },
      });
      await flushPromises();

      await wrapper.find('[data-testid="inspector-docker-exec-user-input"]').setValue('www-data');
      await wrapper.find('[data-testid="inspector-open-exec-btn"]').trigger('click');
      expect(wrapper.emitted('open-exec')?.[0]?.[2]).toBe('www-data');
      wrapper.unmount();
    });

    it('supports Compose per-service Restart and live streaming Logs in ComposeStudioModal', async () => {
      const requests: Array<{ url: string; body: Record<string, unknown> }> = [];
      globalThis.fetch = vi.fn().mockImplementation((url: string, init?: RequestInit) => {
        const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
        requests.push({ url, body });
        if (url.includes('/deploy-log')) {
          return Promise.resolve(
            jsonRes({
              data: {
                id: 'stk-1',
                name: 'edge-stack',
                stack_kind: DOCKER_STACK_KIND.COMPOSE_YAML,
                status: 'running',
                last_deploy_status: 'succeeded',
                last_deploy_log: 'deployed ok',
                last_deployed_at: new Date().toISOString(),
                env_keys: [],
                has_env: false,
              },
            }),
          );
        }
        if (url.includes('/compose/ps')) {
          return Promise.resolve(
            jsonRes({
              data: {
                stack_name: 'edge-stack',
                action: 'ps',
                status: 'succeeded',
                exit_code: 0,
                output: 'web running',
                truncated: false,
                services: [
                  { service: 'web', container_name: 'edge-web-1', image: 'nginx:1.27', state: 'running', status: 'Up 2m', ports: [] },
                ],
                duration_ms: 42,
              },
            }),
          );
        }
        if (url.includes('/compose/restart')) {
          return Promise.resolve(
            jsonRes({
              data: {
                stack_name: 'edge-stack',
                action: 'restart',
                status: 'succeeded',
                exit_code: 0,
                output: 'restarted web',
                truncated: false,
                services: [
                  { service: 'web', container_name: 'edge-web-1', image: 'nginx:1.27', state: 'running', status: 'Up 1s', ports: [] },
                ],
                duration_ms: 95,
              },
            }),
          );
        }
        if (url.includes('/compose/stk-1/stream')) {
          return Promise.resolve(
            sseRes([
              { event: 'log', data: { seq: 1, fd: 'stdout', data: 'web | listening on :80\n' } },
              { event: 'done', data: { seq: 2, exit_code: 0 } },
            ]),
          );
        }
        return Promise.resolve(jsonRes({ data: {} }));
      }) as unknown as typeof fetch;

      const stack: DockerStackDto = {
        id: 'stk-1',
        workspace_id: TEST_WS_ID,
        node_id: TEST_NODE_ID,
        name: 'edge-stack',
        stack_kind: DOCKER_STACK_KIND.COMPOSE_YAML,
        compose_yaml: 'services:\n  web:\n    image: nginx\n',
        normalized_spec: { compose_studio: true, services: ['web'] },
        spec_sha256: 'abcdef123456',
        status: 'running',
        services_count: 1,
        last_error: null,
        last_reconciled_at: null,
        locked_until: null,
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      };

      const wrapper = mount(ComposeStudioModal, {
        props: { open: true, dockerNodes: [], registries: [], initialStack: stack },
        global: { stubs: { teleport: true } },
      });
      await flushPromises();

      await wrapper.find('[data-testid="compose-action-ps-btn"]').trigger('click');
      await flushPromises();

      await wrapper.find('[data-testid="compose-svc-restart-web"]').trigger('click');
      await flushPromises();
      const restartReq = requests.find((r) => r.url.includes('/compose/restart'));
      expect(restartReq?.body).toMatchObject({ service: 'web' });

      await wrapper.find('[data-testid="compose-svc-logs-web"]').trigger('click');
      await flushPromises();
      const streamReq = requests.find((r) => r.url.includes('/compose/stk-1/stream'));
      expect(streamReq?.body).toMatchObject({ action: 'logs', service: 'web' });
      expect(wrapper.find('[data-testid="compose-svc-live-terminal"]').text()).toContain('listening on :80');
      wrapper.unmount();
    });

    it('renders Volume Usage & Network Detail drawers cleanly', async () => {
      globalThis.fetch = vi.fn().mockImplementation((url: string) => {
        if (url.includes('/volumes/pg_data/usage')) {
          return Promise.resolve(
            jsonRes({
              data: {
                name: 'pg_data',
                driver: 'local',
                mountpoint: '/var/lib/docker/volumes/pg_data/_data',
                size_bytes: 256 * 1024 * 1024,
                ref_count: 2,
                used_by_containers: ['postgres-primary', 'pg-backup'],
                labels: { tier: 'db' },
              },
            }),
          );
        }
        return Promise.resolve(
          jsonRes({
            data: {
              id: 'net123',
              name: 'app-mesh',
              driver: 'bridge',
              scope: 'local',
              internal: true,
              attachable: true,
              enable_ipv6: false,
              created_at: new Date().toISOString(),
              ipam_driver: 'default',
              ipam_pools: [{ subnet: '172.28.0.0/16', gateway: '172.28.0.1' }],
              endpoints: [{ container_id: 'c1', container_name: 'api-gateway', ipv4_address: '172.28.0.2/16', mac_address: '02:42:ac:1c:00:02' }],
              options: { 'com.docker.network.bridge.enable_icc': 'true' },
              labels: {},
              endpoints_truncated: false,
            },
          }),
        );
      }) as unknown as typeof fetch;

      const volWrap = mount(DockerVolumeUsageDrawer, {
        props: { open: true, volumeName: 'pg_data', nodeId: TEST_NODE_ID },
        global: { stubs: { teleport: true } },
      });
      await flushPromises();
      expect(volWrap.find('[data-testid="volume-usage-refcount"]').text()).toBe('2');
      expect(volWrap.find('[data-testid="volume-usage-containers"]').text()).toContain('postgres-primary');
      volWrap.unmount();

      const netWrap = mount(DockerNetworkDetailDrawer, {
        props: { open: true, networkIdOrName: 'net123', networkName: 'app-mesh', nodeId: TEST_NODE_ID },
        global: { stubs: { teleport: true } },
      });
      await flushPromises();
      expect(netWrap.find('[data-testid="network-detail-ipam-list"]').text()).toContain('172.28.0.0/16');
      expect(netWrap.find('[data-testid="network-detail-endpoints-table"]').text()).toContain('api-gateway');
      netWrap.unmount();
    });
  });

  describe('4. K8s Workbench Depth (Pod previous/timestamps, ConfigMap K/V Editor, 0-Cluster CTA)', () => {
    it('passes previous=true and timestamps=true toggles on K8s Pod SSE log streams', async () => {
      const logUrls: string[] = [];
      globalThis.fetch = vi.fn().mockImplementation((url: string) => {
        if (url.includes('/pods/prod/web-0/logs')) {
          logUrls.push(url);
          const encoder = new TextEncoder();
          const stream = new ReadableStream<Uint8Array>({
            start(controller) {
              controller.enqueue(encoder.encode('data: 2026-12-11T00:00:00Z boot ok\n\n'));
              controller.close();
            },
          });
          return Promise.resolve(new Response(stream, { status: 200, headers: { 'Content-Type': 'text/event-stream' } }));
        }
        return Promise.resolve(jsonRes({ data: { status: 'Running', env: [], masked_manifest: {}, events: [] } }));
      }) as unknown as typeof fetch;

      const wrapper = mount(WorkloadInspectorDrawer, {
        props: {
          open: true,
          workload: makeK8sPod(),
          clusterId: TEST_CLUSTER_ID,
          initialTab: DRAWER_TAB.POD_LOGS,
        },
        global: { stubs: { teleport: true, RouterLink: { template: '<a><slot /></a>' } } },
      });
      await flushPromises();
      expect(logUrls.some((u) => u.includes('timestamps=true'))).toBe(true);

      await wrapper.find('[data-testid="inspector-pod-logs-previous-toggle"]').setValue(true);
      await flushPromises();
      expect(logUrls.some((u) => u.includes('previous=true') && u.includes('timestamps=true'))).toBe(true);

      // Explicitly serialize timestamps=false when toggled off so BE unwrap_or(true) does not override it
      await wrapper.find('[data-testid="inspector-pod-logs-timestamps-toggle"]').setValue(false);
      await flushPromises();
      expect(logUrls.some((u) => u.includes('timestamps=false'))).toBe(true);
      wrapper.unmount();
    });

    it('lists ConfigMaps, edits a key inside CodeEditor, and saves via PUT with expected_resource_version & Step-Up', async () => {
      const app = useAppStore();
      const auth = useAuthStore();
      if (auth.user) auth.user.totp_enabled = true;
      const stepUpSpy = vi.spyOn(app, 'requestStepUp').mockResolvedValue('verified-cm-stepup');
      let putUrl = '';
      let putBody: Record<string, unknown> | null = null;
      globalThis.fetch = vi.fn().mockImplementation((url: string, init?: RequestInit) => {
        if ((init?.method ?? 'GET') === 'PUT') {
          putUrl = url;
          putBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
          return Promise.resolve(
            jsonRes({
              data: {
                name: 'app-config',
                namespace: 'prod',
                resource_version: '42',
                data: putBody.data,
              },
            }),
          );
        }
        return Promise.resolve(
          jsonRes({
            data: {
              items: [
                {
                  name: 'app-config',
                  namespace: 'prod',
                  resource_version: '41',
                  data: { 'app.yaml': 'replicas: 2\n' },
                },
              ],
            },
          }),
        );
      }) as unknown as typeof fetch;

      const wrapper = mount(K8sConfigMapEditorDrawer, {
        props: {
          open: true,
          clusterId: TEST_CLUSTER_ID,
          namespace: 'prod',
          initialConfigMapName: 'app-config',
          canMutate: true,
        },
        global: { stubs: { teleport: true } },
      });
      await flushPromises();

      // Rejects "." and ".." keys
      await wrapper.find('[data-testid="cm-add-key-input"]').setValue('..');
      await wrapper.find('form').trigger('submit');
      expect(wrapper.text()).toContain('cannot be "." or ".."');

      const ta = wrapper.find('[data-testid="cm-value-editor-textarea"]');
      expect((ta.element as HTMLTextAreaElement).value).toBe('replicas: 2\n');
      await ta.setValue('replicas: 5\n');
      await flushPromises();

      await wrapper.find('[data-testid="cm-save-btn"]').trigger('click');
      await flushPromises();

      expect(stepUpSpy).toHaveBeenCalledWith(
        expect.objectContaining({ action: ACTION_K8S_CONFIGMAP_UPDATE }),
      );
      expect(putUrl).toContain(`/api/v1/workloads/k8s/clusters/${TEST_CLUSTER_ID}/namespaces/prod/configmaps/app-config`);
      expect(putBody).toEqual({
        data: { 'app.yaml': 'replicas: 5\n' },
        expected_resource_version: '41',
        mode: CONFIGMAP_UPDATE_MODE.REPLACE,
      });
      expect(wrapper.find('[data-testid="cm-notice-banner"]').text()).toContain('Saved ConfigMap prod/app-config');
      wrapper.unmount();
    });

    it('enforces Admin + 4-Eyes canonical data_sha256 (UTF-8 byte lengths) for kube-system ConfigMaps', async () => {
      // UTF-8 multibyte check: "héllo" is 6 UTF-8 bytes (not 5 UTF-16 code units!)
      const dataSha = await computeConfigMapDataSha256({ 'b.txt': 'héllo', 'a.txt': 'ok' });
      const expectedSha = await sha256HexBytes('5:a.txt=2:ok\n5:b.txt=6:héllo\n');
      expect(dataSha).toBe(expectedSha);

      const canonical = buildK8sConfigMapApprovalPayload({
        clusterId: TEST_CLUSTER_ID,
        namespace: 'kube-system',
        name: 'coredns',
        mode: CONFIGMAP_UPDATE_MODE.REPLACE,
        keys: ['b.txt', 'a.txt'],
        removeKeys: [],
        dataSha256: expectedSha ?? '',
      });
      expect(canonical).toEqual({
        action: 'update_configmap',
        cluster_id: TEST_CLUSTER_ID,
        namespace: 'kube-system',
        name: 'coredns',
        mode: 'replace',
        keys: ['a.txt', 'b.txt'],
        remove_keys: [],
        data_sha256: expectedSha,
      });

      globalThis.fetch = vi.fn().mockImplementation((url: string) => {
        if (url.includes('/api/v1/approvals')) {
          return Promise.resolve(jsonRes({ data: { items: [] } }));
        }
        return Promise.resolve(
          jsonRes({
            data: {
              items: [
                {
                  name: 'coredns',
                  namespace: 'kube-system',
                  resource_version: '9',
                  data: { Corefile: '.:53 { forward . 1.1.1.1 }\n' },
                },
              ],
            },
          }),
        );
      }) as unknown as typeof fetch;

      // Non-admin operator sees kube-system read-only guard and no Save button
      const nonAdminWrap = mount(K8sConfigMapEditorDrawer, {
        props: {
          open: true,
          clusterId: TEST_CLUSTER_ID,
          namespace: 'kube-system',
          initialConfigMapName: 'coredns',
          canMutate: true,
          isAdmin: false,
          requireFourEyes: true,
        },
        global: { stubs: { teleport: true } },
      });
      await flushPromises();
      expect(nonAdminWrap.find('[data-testid="cm-kubesystem-admin-guard"]').exists()).toBe(true);
      expect(nonAdminWrap.find('[data-testid="cm-save-btn"]').exists()).toBe(false);
      nonAdminWrap.unmount();

      // Admin in team 4-Eyes mode sees FourEyesApprovalBar for kube-system
      setTeamFourEyesMode();
      const adminWrap = mount(K8sConfigMapEditorDrawer, {
        props: {
          open: true,
          clusterId: TEST_CLUSTER_ID,
          namespace: 'kube-system',
          initialConfigMapName: 'coredns',
          canMutate: true,
          isAdmin: true,
          requireFourEyes: true,
        },
        global: { stubs: { teleport: true } },
      });
      await flushPromises();
      expect(adminWrap.find('[data-testid="cm-approval-input"]').exists()).toBe(true);
      adminWrap.unmount();
    });

    it('displays actionable 0-cluster CTA linking to /hosts?tab=clusters when 0 K8s clusters exist', async () => {
      const wrapper = mount(HelmReleasesTab, {
        props: {
          clusters: [],
          clustersLoading: false,
          selectedClusterId: 'all',
          selectedNamespace: 'all',
          isAdmin: true,
          isOperatorOrHigher: true,
          requireFourEyes: false,
          workspaceId: TEST_WS_ID,
        },
        global: {
          stubs: {
            RouterLink: {
              props: ['to'],
              template: '<a :href="typeof to === \'string\' ? to : to.path"><slot /></a>',
            },
          },
        },
      });
      await flushPromises();

      const cta = wrapper.find('[data-testid="k8s-connect-cluster-cta"]');
      expect(cta.exists()).toBe(true);
      expect(cta.text()).toContain('Import Kubeconfig / Connect Cluster');
      expect(cta.attributes('href')).toBe('/hosts?tab=clusters');
      wrapper.unmount();
    });
  });
});
