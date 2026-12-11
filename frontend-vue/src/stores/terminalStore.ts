import { computed, ref } from 'vue';
import { defineStore } from 'pinia';
import {
  shellPresetDisplayCmd,
  type ContainerShellPreset,
} from '@/api/dockerOps';
import { base64ToUtf8, utf8ToBase64 } from '@/utils/format';

export const MAX_DOCK_TABS = 8;
export const XTERM_SCROLLBACK_LINES = 5000;
const MAX_PENDING_CHUNKS = 512;

export type TerminalTabKind = 'pty' | 'exec';
export type TerminalDockMode = 'hidden' | 'minimized' | 'open' | 'maximized';
export type TerminalTabStatus = 'idle' | 'connecting' | 'connected' | 'closed' | 'error';

export interface ReconnectSessionResult {
  wsUrl: string;
  ticket: string;
}

export interface OpenTerminalSessionOptions {
  id: string;
  kind: TerminalTabKind;
  title: string;
  subtitle?: string;
  wsUrl: string;
  ticket?: string;
  shellCmd?: string;
  shellPreset?: ContainerShellPreset;
  execUser?: string;
  defaultTimeoutSecs?: number;
  idleResetOnActivity?: boolean;
  onReconnect?: () => Promise<ReconnectSessionResult>;
  onShellChange?: (preset: ContainerShellPreset) => Promise<ReconnectSessionResult>;
  onUserChange?: (user: string) => Promise<ReconnectSessionResult>;
}

export interface TerminalTab {
  id: string;
  kind: TerminalTabKind;
  title: string;
  subtitle: string;
  wsUrl: string;
  ticket?: string;
  shellCmd?: string;
  shellPreset?: ContainerShellPreset;
  execUser?: string;
  status: TerminalTabStatus;
  error: string | null;
  exitCode: number | null;
  remainingSecs: number;
  defaultTimeoutSecs: number;
  idleResetOnActivity: boolean;
  reconnecting: boolean;
  onReconnect?: () => Promise<ReconnectSessionResult>;
  onShellChange?: (preset: ContainerShellPreset) => Promise<ReconnectSessionResult>;
  onUserChange?: (user: string) => Promise<ReconnectSessionResult>;
}

interface TerminalFrame {
  type: 'stdin' | 'resize' | 'stdout' | 'stderr' | 'exit';
  data_b64?: string;
  cols?: number;
  rows?: number;
  code?: number;
}

interface TabRuntime {
  socket: WebSocket | null;
  countdownTimer: ReturnType<typeof setInterval> | null;
  listeners: Set<(chunk: string) => void>;
  pendingChunks: string[];
  epoch: number;
}

export const useTerminalStore = defineStore('terminal', () => {
  const tabs = ref<TerminalTab[]>([]);
  const activeTabId = ref<string | null>(null);
  const dockMode = ref<TerminalDockMode>('hidden');
  const dockError = ref<string | null>(null);

  const runtimes = new Map<string, TabRuntime>();

  const activeTab = computed<TerminalTab | null>(
    () => tabs.value.find((t) => t.id === activeTabId.value) ?? null,
  );

  function findTab(id: string): TerminalTab | undefined {
    return tabs.value.find((t) => t.id === id);
  }

  function ensureRuntime(id: string): TabRuntime {
    let rt = runtimes.get(id);
    if (!rt) {
      rt = {
        socket: null,
        countdownTimer: null,
        listeners: new Set(),
        pendingChunks: [],
        epoch: 0,
      };
      runtimes.set(id, rt);
    }
    return rt;
  }

  function emitOutput(id: string, chunk: string): void {
    const rt = runtimes.get(id);
    if (!rt || !chunk) return;
    if (rt.listeners.size === 0) {
      if (rt.pendingChunks.length >= MAX_PENDING_CHUNKS) {
        rt.pendingChunks.shift();
      }
      rt.pendingChunks.push(chunk);
      return;
    }
    for (const cb of rt.listeners) {
      cb(chunk);
    }
  }

  function stopTimer(rt: TabRuntime): void {
    if (rt.countdownTimer) {
      clearInterval(rt.countdownTimer);
      rt.countdownTimer = null;
    }
  }

  function detachSocket(rt: TabRuntime): void {
    stopTimer(rt);
    if (rt.socket) {
      rt.socket.onopen = null;
      rt.socket.onmessage = null;
      rt.socket.onerror = null;
      rt.socket.onclose = null;
      if (rt.socket.readyState === 0 || rt.socket.readyState === 1) {
        rt.socket.close();
      }
      rt.socket = null;
    }
  }

  function startCountdown(id: string, expectedEpoch: number): void {
    const rt = runtimes.get(id);
    const tab = findTab(id);
    if (!rt || !tab || rt.epoch !== expectedEpoch) return;
    stopTimer(rt);
    tab.remainingSecs = tab.defaultTimeoutSecs;
    rt.countdownTimer = setInterval(() => {
      const current = findTab(id);
      const currentRt = runtimes.get(id);
      if (!current || !currentRt || currentRt.epoch !== expectedEpoch) {
        if (currentRt) stopTimer(currentRt);
        return;
      }
      if (current.remainingSecs > 0) {
        current.remainingSecs -= 1;
      } else {
        disconnectTab(id);
      }
    }, 1000);
  }

  function connectTab(id: string, wsUrl: string, ticket?: string): void {
    const tab = findTab(id);
    if (!tab) return;
    const rt = ensureRuntime(id);
    rt.epoch += 1;
    const expectedEpoch = rt.epoch;
    detachSocket(rt);

    tab.wsUrl = wsUrl;
    tab.ticket = ticket;
    tab.error = null;
    tab.exitCode = null;
    tab.status = 'connecting';
    tab.remainingSecs = tab.defaultTimeoutSecs;

    const trimmedTicket = ticket?.trim();
    const protocols = trimmedTicket
      ? ['k8sagents-v1', `k8sagents-ticket.${trimmedTicket}`]
      : ['k8sagents-v1'];
    const ws = new WebSocket(wsUrl, protocols);
    rt.socket = ws;

    ws.onopen = () => {
      const current = findTab(id);
      const currentRt = runtimes.get(id);
      if (!current || !currentRt || currentRt.epoch !== expectedEpoch) return;
      current.status = 'connected';
      startCountdown(id, expectedEpoch);
    };

    ws.onmessage = (event: MessageEvent) => {
      if (typeof event.data !== 'string') return;
      const current = findTab(id);
      const currentRt = runtimes.get(id);
      if (!current || !currentRt || currentRt.epoch !== expectedEpoch) return;
      try {
        const frame = JSON.parse(event.data) as TerminalFrame;
        if (current.idleResetOnActivity) {
          current.remainingSecs = current.defaultTimeoutSecs;
        }
        if ((frame.type === 'stdout' || frame.type === 'stderr') && frame.data_b64) {
          emitOutput(id, base64ToUtf8(frame.data_b64));
        } else if (frame.type === 'exit') {
          current.exitCode = typeof frame.code === 'number' ? frame.code : 0;
          emitOutput(id, `\r\n[process exited with code ${current.exitCode}]\r\n`);
          disconnectTab(id);
        }
      } catch {
        // Ignore malformed terminal frames.
      }
    };

    ws.onerror = () => {
      const current = findTab(id);
      const currentRt = runtimes.get(id);
      if (!current || !currentRt || currentRt.epoch !== expectedEpoch) return;
      current.status = 'error';
      current.error = 'Terminal WebSocket connection failed.';
      stopTimer(currentRt);
    };

    ws.onclose = () => {
      const current = findTab(id);
      const currentRt = runtimes.get(id);
      if (!current || !currentRt || currentRt.epoch !== expectedEpoch) return;
      stopTimer(currentRt);
      if (current.status !== 'error') {
        current.status = 'closed';
      }
    };
  }

  function openSession(opts: OpenTerminalSessionOptions): TerminalTab | null {
    dockError.value = null;
    const defaultTimeout =
      opts.defaultTimeoutSecs ?? (opts.kind === 'pty' ? 30 * 60 : 15 * 60);
    const idleReset = opts.idleResetOnActivity ?? opts.kind === 'exec';

    const existing = findTab(opts.id);
    if (existing) {
      existing.title = opts.title;
      existing.subtitle = opts.subtitle ?? existing.subtitle;
      existing.shellCmd = opts.shellCmd ?? existing.shellCmd;
      existing.shellPreset = opts.shellPreset ?? existing.shellPreset;
      if (opts.execUser !== undefined) existing.execUser = opts.execUser;
      existing.defaultTimeoutSecs = defaultTimeout;
      existing.idleResetOnActivity = idleReset;
      if (opts.onReconnect) existing.onReconnect = opts.onReconnect;
      if (opts.onShellChange) existing.onShellChange = opts.onShellChange;
      if (opts.onUserChange) existing.onUserChange = opts.onUserChange;
      activeTabId.value = existing.id;
      dockMode.value = 'open';

      if (
        existing.status === 'closed' ||
        existing.status === 'error' ||
        existing.status === 'idle' ||
        existing.wsUrl !== opts.wsUrl ||
        existing.ticket !== opts.ticket
      ) {
        connectTab(existing.id, opts.wsUrl, opts.ticket);
      }
      return existing;
    }

    if (tabs.value.length >= MAX_DOCK_TABS) {
      const stale = tabs.value.find((t) => t.status === 'closed' || t.status === 'error');
      if (stale) {
        closeTab(stale.id);
      } else {
        dockError.value = `Maximum of ${MAX_DOCK_TABS} terminal tabs reached. Close an active session first.`;
        dockMode.value = 'open';
        return null;
      }
    }

    const newTab: TerminalTab = {
      id: opts.id,
      kind: opts.kind,
      title: opts.title,
      subtitle: opts.subtitle ?? (opts.kind === 'pty' ? 'Host PTY' : 'Container Exec'),
      wsUrl: opts.wsUrl,
      ticket: opts.ticket,
      shellCmd: opts.shellCmd,
      shellPreset: opts.shellPreset,
      execUser: opts.execUser,
      status: 'idle',
      error: null,
      exitCode: null,
      remainingSecs: defaultTimeout,
      defaultTimeoutSecs: defaultTimeout,
      idleResetOnActivity: idleReset,
      reconnecting: false,
      onReconnect: opts.onReconnect,
      onShellChange: opts.onShellChange,
      onUserChange: opts.onUserChange,
    };

    tabs.value.push(newTab);
    activeTabId.value = newTab.id;
    dockMode.value = 'open';
    connectTab(newTab.id, opts.wsUrl, opts.ticket);
    return findTab(newTab.id) ?? newTab;
  }

  function activateTab(id: string): void {
    if (!findTab(id)) return;
    activeTabId.value = id;
    if (dockMode.value === 'hidden' || dockMode.value === 'minimized') {
      dockMode.value = 'open';
    }
  }

  function disconnectTab(id: string): void {
    const tab = findTab(id);
    const rt = runtimes.get(id);
    if (rt) {
      rt.epoch += 1;
      detachSocket(rt);
    }
    if (tab && (tab.status === 'connected' || tab.status === 'connecting')) {
      tab.status = 'closed';
    }
  }

  async function reconnectTab(id: string): Promise<void> {
    const tab = findTab(id);
    const rt = ensureRuntime(id);
    if (!tab || tab.reconnecting) return;

    const currentEpoch = rt.epoch;
    if (!tab.onReconnect) {
      connectTab(id, tab.wsUrl, tab.ticket);
      return;
    }

    tab.reconnecting = true;
    tab.error = null;
    try {
      const next = await tab.onReconnect();
      const latestTab = findTab(id);
      const latestRt = runtimes.get(id);
      if (!latestTab || !latestRt || latestRt.epoch !== currentEpoch) return;
      connectTab(id, next.wsUrl, next.ticket);
    } catch (err) {
      const latestTab = findTab(id);
      const latestRt = runtimes.get(id);
      if (latestTab && latestRt && latestRt.epoch === currentEpoch) {
        latestTab.status = 'error';
        latestTab.error =
          err instanceof Error && err.message
            ? err.message
            : 'Unable to reconnect terminal session.';
      }
    } finally {
      const latestTab = findTab(id);
      if (latestTab) {
        latestTab.reconnecting = false;
      }
    }
  }

  async function switchTabShell(id: string, preset: ContainerShellPreset): Promise<void> {
    const tab = findTab(id);
    const rt = ensureRuntime(id);
    if (!tab || !tab.onShellChange || tab.reconnecting) return;

    const prevPreset = tab.shellPreset;
    const prevCmd = tab.shellCmd;
    const currentEpoch = rt.epoch;
    tab.reconnecting = true;
    tab.error = null;
    tab.shellPreset = preset;
    tab.shellCmd = shellPresetDisplayCmd(preset);
    try {
      const next = await tab.onShellChange(preset);
      const latestTab = findTab(id);
      const latestRt = runtimes.get(id);
      if (!latestTab || !latestRt || latestRt.epoch !== currentEpoch) return;
      connectTab(id, next.wsUrl, next.ticket);
    } catch (err) {
      const latestTab = findTab(id);
      const latestRt = runtimes.get(id);
      if (latestTab && latestRt && latestRt.epoch === currentEpoch) {
        latestTab.shellPreset = prevPreset;
        latestTab.shellCmd = prevCmd;
        latestTab.error =
          err instanceof Error && err.message
            ? err.message
            : 'Unable to switch container shell.';
      }
    } finally {
      const latestTab = findTab(id);
      if (latestTab) {
        latestTab.reconnecting = false;
      }
    }
  }

  async function switchTabUser(id: string, user: string): Promise<void> {
    const tab = findTab(id);
    const rt = ensureRuntime(id);
    if (!tab || !tab.onUserChange || tab.reconnecting) return;

    const prevUser = tab.execUser;
    const currentEpoch = rt.epoch;
    const normalized = user.trim();
    tab.reconnecting = true;
    tab.error = null;
    tab.execUser = normalized;
    try {
      const next = await tab.onUserChange(normalized);
      const latestTab = findTab(id);
      const latestRt = runtimes.get(id);
      if (!latestTab || !latestRt || latestRt.epoch !== currentEpoch) return;
      connectTab(id, next.wsUrl, next.ticket);
    } catch (err) {
      const latestTab = findTab(id);
      const latestRt = runtimes.get(id);
      if (latestTab && latestRt && latestRt.epoch === currentEpoch) {
        latestTab.execUser = prevUser;
        latestTab.error =
          err instanceof Error && err.message
            ? err.message
            : 'Unable to switch container exec user.';
      }
    } finally {
      const latestTab = findTab(id);
      if (latestTab) {
        latestTab.reconnecting = false;
      }
    }
  }

  function closeTab(id: string): void {
    const idx = tabs.value.findIndex((t) => t.id === id);
    const rt = runtimes.get(id);
    if (rt) {
      rt.epoch += 1;
      detachSocket(rt);
      rt.listeners.clear();
      rt.pendingChunks = [];
      runtimes.delete(id);
    }
    if (idx === -1) return;

    tabs.value.splice(idx, 1);
    if (tabs.value.length === 0) {
      activeTabId.value = null;
      dockMode.value = 'hidden';
      dockError.value = null;
    } else if (activeTabId.value === id) {
      const nextIdx = Math.min(idx, tabs.value.length - 1);
      activeTabId.value = tabs.value[nextIdx].id;
    }
  }

  function closeAll(): void {
    for (const rt of runtimes.values()) {
      rt.epoch += 1;
      detachSocket(rt);
      rt.listeners.clear();
      rt.pendingChunks = [];
    }
    runtimes.clear();
    tabs.value = [];
    activeTabId.value = null;
    dockMode.value = 'hidden';
    dockError.value = null;
  }

  function setDockMode(mode: TerminalDockMode): void {
    if (tabs.value.length === 0 && mode !== 'hidden') {
      dockMode.value = 'hidden';
      return;
    }
    dockMode.value = mode;
  }

  function sendStdin(id: string, data: string): void {
    const tab = findTab(id);
    const rt = runtimes.get(id);
    if (!tab || !rt?.socket || rt.socket.readyState !== 1) return;
    if (tab.idleResetOnActivity) {
      tab.remainingSecs = tab.defaultTimeoutSecs;
    }
    rt.socket.send(
      JSON.stringify({
        type: 'stdin',
        data_b64: utf8ToBase64(data),
      }),
    );
  }

  function sendResize(id: string, cols: number, rows: number): void {
    const rt = runtimes.get(id);
    if (!rt?.socket || rt.socket.readyState !== 1) return;
    rt.socket.send(
      JSON.stringify({
        type: 'resize',
        cols: Math.max(1, Math.min(500, Math.round(cols))),
        rows: Math.max(1, Math.min(500, Math.round(rows))),
      }),
    );
  }

  function registerOutputListener(id: string, cb: (chunk: string) => void): () => void {
    const rt = ensureRuntime(id);
    rt.listeners.add(cb);
    if (rt.pendingChunks.length > 0) {
      const buffered = rt.pendingChunks.splice(0, rt.pendingChunks.length);
      for (const chunk of buffered) {
        cb(chunk);
      }
    }
    return () => {
      rt.listeners.delete(cb);
    };
  }

  return {
    tabs,
    activeTabId,
    activeTab,
    dockMode,
    dockError,
    openSession,
    activateTab,
    disconnectTab,
    reconnectTab,
    switchTabShell,
    switchTabUser,
    closeTab,
    closeAll,
    setDockMode,
    sendStdin,
    sendResize,
    registerOutputListener,
  };
});
