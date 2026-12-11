<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, watch } from 'vue';
import { Terminal, type IDisposable, type ITheme } from '@xterm/xterm';
import { CanvasAddon } from '@xterm/addon-canvas';
import { FitAddon } from '@xterm/addon-fit';
import {
  CONTAINER_SHELL_PRESET,
  CONTAINER_SHELL_PRESET_OPTIONS,
  isValidContainerExecUser,
  type ContainerShellPreset,
} from '@/api/dockerOps';
import { useAppStore } from '@/stores/appStore';
import {
  useTerminalStore,
  XTERM_SCROLLBACK_LINES,
  type TerminalTabStatus,
} from '@/stores/terminalStore';
import BaseIcon from '@/components/common/BaseIcon.vue';

const TAB_KIND = {
  PTY: 'pty',
  EXEC: 'exec',
} as const;

interface XtermInstanceHandle {
  term: Terminal;
  canvasAddon: CanvasAddon;
  fitAddon: FitAddon;
  onDataDisposable: IDisposable;
  unsubscribeOutput: () => void;
  resizeObserver: ResizeObserver;
  resizeTimer: ReturnType<typeof setTimeout> | null;
}

const RESIZE_DEBOUNCE_MS = 80;

const app = useAppStore();
const terminalStore = useTerminalStore();

const containerRefs = new Map<string, HTMLElement>();
const instances = new Map<string, XtermInstanceHandle>();

const activeTab = computed(() => terminalStore.activeTab);
const userDraft = ref('');
const userDraftError = computed(() => {
  const trimmed = userDraft.value.trim();
  if (!trimmed) return null;
  return isValidContainerExecUser(trimmed) ? null : 'Invalid --user format';
});

watch(
  () => [activeTab.value?.id, activeTab.value?.execUser] as const,
  ([, execUser]) => {
    userDraft.value = execUser ?? '';
  },
  { immediate: true },
);
const isExpanded = computed(
  () => terminalStore.dockMode === 'open' || terminalStore.dockMode === 'maximized',
);

const dockClass = computed(() => ({
  'is-minimized': terminalStore.dockMode === 'minimized',
  'is-maximized': terminalStore.dockMode === 'maximized',
}));

function readCssToken(styles: CSSStyleDeclaration, name: string): string | undefined {
  const val = styles.getPropertyValue(name).trim();
  return val.length > 0 ? val : undefined;
}

function buildXtermTheme(): ITheme {
  if (typeof document === 'undefined' || typeof getComputedStyle !== 'function') {
    return {};
  }
  const styles = getComputedStyle(document.documentElement);
  return {
    background: readCssToken(styles, '--surface-0'),
    foreground: readCssToken(styles, '--text-primary'),
    cursor: readCssToken(styles, '--focus-ring'),
    cursorAccent: readCssToken(styles, '--surface-0'),
    selectionBackground: readCssToken(styles, '--color-surface-active'),
    black: readCssToken(styles, '--surface-1'),
    red: readCssToken(styles, '--color-status-offline'),
    green: readCssToken(styles, '--color-status-online'),
    yellow: readCssToken(styles, '--color-status-warning'),
    blue: readCssToken(styles, '--chart-cpu'),
    cyan: readCssToken(styles, '--chart-net'),
    white: readCssToken(styles, '--text-secondary'),
    brightBlack: readCssToken(styles, '--text-muted'),
    brightWhite: readCssToken(styles, '--text-primary'),
  };
}

function formatCountdown(secs: number): string {
  const safe = Math.max(0, Math.floor(secs));
  const m = Math.floor(safe / 60);
  const s = safe % 60;
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
}

function statusDotClass(status: TerminalTabStatus): string {
  if (status === 'connected') return 'dot-success';
  if (status === 'connecting') return 'dot-warning';
  if (status === 'error') return 'dot-danger';
  return 'dot-neutral';
}

function setContainerRef(id: string, el: unknown): void {
  if (el instanceof HTMLElement) {
    containerRefs.set(id, el);
  } else {
    containerRefs.delete(id);
  }
}

function scheduleFit(id: string): void {
  const handle = instances.get(id);
  if (!handle) return;
  if (handle.resizeTimer) {
    clearTimeout(handle.resizeTimer);
  }
  handle.resizeTimer = setTimeout(() => {
    handle.resizeTimer = null;
    const el = containerRefs.get(id);
    if (!el || !isExpanded.value) return;
    try {
      handle.fitAddon.fit();
      terminalStore.sendResize(id, handle.term.cols, handle.term.rows);
    } catch {
      // Ignore layout fit errors when container is collapsed or detaching.
    }
  }, RESIZE_DEBOUNCE_MS);
}

function mountTerminalInstance(id: string, el: HTMLElement): void {
  if (instances.has(id)) return;
  const term = new Terminal({
    scrollback: XTERM_SCROLLBACK_LINES,
    convertEol: true,
    fontFamily: "'JetBrains Mono Variable', 'JetBrains Mono', monospace",
    fontSize: 12,
    theme: buildXtermTheme(),
  });
  const canvasAddon = new CanvasAddon();
  const fitAddon = new FitAddon();

  // Load CanvasAddon BEFORE term.open() so xterm renders via <canvas> without <style> injection (strict CSP).
  term.loadAddon(canvasAddon);
  term.loadAddon(fitAddon);
  term.open(el);

  const onDataDisposable = term.onData((data) => {
    terminalStore.sendStdin(id, data);
  });
  const unsubscribeOutput = terminalStore.registerOutputListener(id, (chunk) => {
    term.write(chunk);
  });
  const resizeObserver = new ResizeObserver(() => {
    scheduleFit(id);
  });
  resizeObserver.observe(el);

  instances.set(id, {
    term,
    canvasAddon,
    fitAddon,
    onDataDisposable,
    unsubscribeOutput,
    resizeObserver,
    resizeTimer: null,
  });

  scheduleFit(id);
}

function disposeTerminalInstance(id: string): void {
  const handle = instances.get(id);
  if (!handle) return;
  if (handle.resizeTimer) {
    clearTimeout(handle.resizeTimer);
    handle.resizeTimer = null;
  }
  handle.resizeObserver.disconnect();
  handle.onDataDisposable.dispose();
  handle.unsubscribeOutput();
  try {
    handle.fitAddon.dispose();
    handle.canvasAddon.dispose();
  } catch {
    // Ignore double-dispose when Terminal.dispose disposes loaded addons.
  }
  handle.term.dispose();
  instances.delete(id);
}

function sendSoftKey(seq: string): void {
  if (!activeTab.value) return;
  terminalStore.sendStdin(activeTab.value.id, seq);
  instances.get(activeTab.value.id)?.term.focus();
}

function handleShellPresetChange(event: Event): void {
  if (!activeTab.value) return;
  const val = (event.target as HTMLSelectElement | null)?.value as ContainerShellPreset | undefined;
  if (!val) return;
  void terminalStore.switchTabShell(activeTab.value.id, val);
}

function handleExecUserApply(): void {
  if (!activeTab.value || userDraftError.value) return;
  void terminalStore.switchTabUser(activeTab.value.id, userDraft.value.trim());
}

watch(
  () => terminalStore.tabs.map((t) => t.id),
  async (ids) => {
    const activeSet = new Set(ids);
    for (const existingId of Array.from(instances.keys())) {
      if (!activeSet.has(existingId)) {
        disposeTerminalInstance(existingId);
      }
    }
    await nextTick();
    for (const id of ids) {
      const el = containerRefs.get(id);
      if (el && !instances.has(id)) {
        mountTerminalInstance(id, el);
      }
    }
  },
  { immediate: true, flush: 'post' },
);

watch(
  [() => terminalStore.activeTabId, () => terminalStore.dockMode],
  async ([id, mode]) => {
    if (!id || (mode !== 'open' && mode !== 'maximized')) return;
    await nextTick();
    const el = containerRefs.get(id);
    if (el) {
      const existing = instances.get(id);
      if (existing && existing.term.element && !el.contains(existing.term.element)) {
        disposeTerminalInstance(id);
      }
      if (!instances.has(id)) {
        mountTerminalInstance(id, el);
      }
    }
    scheduleFit(id);
  },
);

watch(
  () => app.theme,
  () => {
    const nextTheme = buildXtermTheme();
    for (const handle of instances.values()) {
      handle.term.options = { theme: nextTheme };
    }
  },
);

onUnmounted(() => {
  for (const id of Array.from(instances.keys())) {
    disposeTerminalInstance(id);
  }
  containerRefs.clear();
});
</script>

<template>
  <section
    v-if="terminalStore.tabs.length > 0"
    v-show="terminalStore.dockMode !== 'hidden'"
    class="terminal-dock"
    :class="dockClass"
    aria-label="Persistent Terminal Dock"
  >
    <header class="dock-header">
      <div class="dock-header-left">
        <span class="dock-brand font-mono">
          <BaseIcon name="terminal" :size="14" />
          <span>Terminal</span>
        </span>

        <div class="dock-tablist" role="tablist" aria-label="Open terminal sessions">
          <div
            v-for="tab in terminalStore.tabs"
            :key="tab.id"
            role="presentation"
            class="dock-tab-wrap"
            :class="{ 'is-active': tab.id === terminalStore.activeTabId }"
          >
            <button
              type="button"
              role="tab"
              :aria-selected="tab.id === terminalStore.activeTabId"
              class="dock-tab-btn"
              @click="terminalStore.activateTab(tab.id)"
            >
              <span class="status-dot-6px" :class="statusDotClass(tab.status)" aria-hidden="true" />
              <span class="dock-tab-title truncate">{{ tab.title }}</span>
              <span class="dock-tab-timer font-mono">{{ formatCountdown(tab.remainingSecs) }}</span>
            </button>
            <button
              type="button"
              class="dock-tab-close"
              :aria-label="`Close session ${tab.title}`"
              @click="terminalStore.closeTab(tab.id)"
            >
              <BaseIcon name="x" :size="12" />
            </button>
          </div>
        </div>
      </div>

      <div class="dock-header-actions">
        <button
          v-if="terminalStore.dockMode !== 'minimized'"
          type="button"
          class="btn btn-ghost btn-xs dock-icon-btn"
          aria-label="Minimize terminal dock"
          title="Minimize terminal dock"
          @click="terminalStore.setDockMode('minimized')"
        >
          <BaseIcon name="chevron-down" :size="14" />
        </button>
        <button
          v-else
          type="button"
          class="btn btn-ghost btn-xs dock-icon-btn"
          aria-label="Restore terminal dock"
          title="Restore terminal dock"
          @click="terminalStore.setDockMode('open')"
        >
          <BaseIcon name="chevron-up" :size="14" />
        </button>

        <button
          v-if="terminalStore.dockMode !== 'maximized'"
          type="button"
          class="btn btn-ghost btn-xs dock-icon-btn"
          aria-label="Maximize terminal dock"
          title="Maximize terminal dock"
          @click="terminalStore.setDockMode('maximized')"
        >
          <BaseIcon name="maximize" :size="14" />
        </button>
        <button
          v-else
          type="button"
          class="btn btn-ghost btn-xs dock-icon-btn"
          aria-label="Restore terminal dock"
          title="Restore terminal dock"
          @click="terminalStore.setDockMode('open')"
        >
          <BaseIcon name="minimize" :size="14" />
        </button>

        <button
          type="button"
          class="btn btn-ghost btn-xs dock-icon-btn"
          aria-label="Close all terminal sessions"
          title="Close all terminal sessions"
          @click="terminalStore.closeAll()"
        >
          <BaseIcon name="x" :size="14" />
        </button>
      </div>
    </header>

    <div v-show="isExpanded" class="dock-body">
      <div v-if="activeTab" class="dock-toolbar">
        <div class="dock-toolbar-meta">
          <span class="dock-subtitle truncate">{{ activeTab.subtitle }}</span>
          <span class="badge badge-neutral font-mono">{{ activeTab.status }}</span>
        </div>

        <div class="dock-toolbar-controls">
          <label
            v-if="activeTab.kind === TAB_KIND.EXEC && activeTab.onShellChange"
            class="dock-shell-wrap"
          >
            <span class="sr-only">Container shell preset</span>
            <select
              class="select select-sm dock-shell-select font-mono"
              aria-label="Container shell preset"
              data-testid="dock-shell-preset-select"
              :value="activeTab.shellPreset ?? CONTAINER_SHELL_PRESET.AUTO"
              :disabled="activeTab.reconnecting"
              @change="handleShellPresetChange"
            >
              <option
                v-for="opt in CONTAINER_SHELL_PRESET_OPTIONS"
                :key="opt.value"
                :value="opt.value"
              >
                {{ opt.label }}
              </option>
            </select>
          </label>

          <form
            v-if="activeTab.kind === TAB_KIND.EXEC && activeTab.onUserChange"
            class="dock-user-form"
            @submit.prevent="handleExecUserApply"
          >
            <input
              v-model="userDraft"
              type="text"
              class="input input-sm dock-user-input font-mono"
              placeholder="--user (Admin)"
              title="Optional exec --user (e.g. root or 1000:1000 — Admin required for non-default user)"
              aria-label="Container exec user override"
              data-testid="dock-exec-user-input"
              :disabled="activeTab.reconnecting"
            />
            <button
              type="submit"
              class="btn btn-secondary btn-xs"
              data-testid="dock-exec-user-apply-btn"
              :disabled="activeTab.reconnecting || Boolean(userDraftError)"
            >
              Apply
            </button>
          </form>

          <div class="dock-softkeys" role="group" aria-label="Terminal soft keys">
            <button
              type="button"
              class="btn btn-secondary btn-xs dock-softkey font-mono"
              data-testid="dock-softkey-ctrl-c"
              :disabled="activeTab.status !== 'connected'"
              @click="sendSoftKey('\x03')"
            >
              Ctrl+C
            </button>
            <button
              type="button"
              class="btn btn-secondary btn-xs dock-softkey font-mono"
              data-testid="dock-softkey-ctrl-d"
              :disabled="activeTab.status !== 'connected'"
              @click="sendSoftKey('\x04')"
            >
              Ctrl+D
            </button>
            <button
              type="button"
              class="btn btn-secondary btn-xs dock-softkey font-mono"
              data-testid="dock-softkey-esc"
              :disabled="activeTab.status !== 'connected'"
              @click="sendSoftKey('\x1b')"
            >
              Esc
            </button>
            <button
              type="button"
              class="btn btn-secondary btn-xs dock-softkey font-mono"
              data-testid="dock-softkey-tab"
              :disabled="activeTab.status !== 'connected'"
              @click="sendSoftKey('\t')"
            >
              Tab
            </button>
          </div>

          <button
            v-if="activeTab.onReconnect && (activeTab.status === 'closed' || activeTab.status === 'error')"
            type="button"
            class="btn btn-secondary btn-xs"
            :disabled="activeTab.reconnecting"
            @click="terminalStore.reconnectTab(activeTab.id)"
          >
            <BaseIcon name="refresh" :size="12" />
            <span>{{ activeTab.reconnecting ? 'Reconnecting...' : 'Reconnect' }}</span>
          </button>

          <button
            v-if="activeTab.status === 'connected' || activeTab.status === 'connecting'"
            type="button"
            class="btn btn-danger btn-xs"
            @click="terminalStore.disconnectTab(activeTab.id)"
          >
            Disconnect
          </button>
        </div>
      </div>

      <div
        v-if="terminalStore.dockError || activeTab?.error"
        class="alert-banner dock-alert"
        role="alert"
      >
        <BaseIcon name="alert-circle" :size="14" />
        <span>{{ activeTab?.error || terminalStore.dockError }}</span>
      </div>

      <div class="dock-viewport">
        <div
          v-for="tab in terminalStore.tabs"
          v-show="tab.id === terminalStore.activeTabId"
          :key="tab.id"
          :ref="(el) => setContainerRef(tab.id, el)"
          class="dock-xterm-host"
          :data-tab-id="tab.id"
        />
      </div>
    </div>
  </section>
</template>

<style scoped>
.terminal-dock {
  position: sticky;
  bottom: 0;
  z-index: var(--z-dock);
  width: 100%;
  height: 280px;
  flex-shrink: 0;
  display: flex;
  flex-direction: column;
  background-color: var(--bg-workspace);
  border-top: 1px solid var(--color-border-strong);
  box-shadow: var(--shadow-elevated);
}

.terminal-dock.is-minimized {
  height: var(--dock-header-height);
}

.terminal-dock.is-maximized {
  height: 55vh;
}

.dock-header {
  height: var(--dock-header-height);
  min-height: var(--dock-header-height);
  padding: 0 12px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  background-color: var(--surface-2);
  border-bottom: 1px solid var(--color-border-subtle);
}

.dock-header-left {
  flex: 1 1 0%;
  min-width: 0;
  display: flex;
  align-items: center;
  gap: 12px;
  overflow: hidden;
}

.dock-brand {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: var(--text-caption);
  font-weight: 600;
  color: var(--text-primary);
  flex-shrink: 0;
}

.dock-tablist {
  flex: 1 1 0%;
  min-width: 0;
  display: flex;
  align-items: center;
  gap: 8px;
  overflow-x: auto;
}

.dock-tab-wrap {
  display: inline-flex;
  align-items: center;
  flex-shrink: 0;
  max-width: 220px;
  height: 28px;
  border-radius: var(--rounded-sm);
  border: 1px solid transparent;
  background-color: transparent;
  transition: background-color 0.12s ease, border-color 0.12s ease;
}

.dock-tab-wrap.is-active {
  background-color: var(--bg-btn-tonal);
  border-color: var(--border-interactive);
}

.dock-tab-btn {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  height: 100%;
  padding: 0 8px;
  border: 0;
  background: transparent;
  color: var(--text-secondary);
  font-size: var(--text-caption);
}

.dock-tab-wrap.is-active .dock-tab-btn {
  color: var(--text-primary);
  font-weight: 500;
}

.dock-tab-title {
  max-width: 120px;
}

.dock-tab-timer {
  font-size: 11px;
  color: var(--text-muted);
}

.dock-tab-close {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 24px;
  height: 24px;
  margin-right: 2px;
  border: 0;
  border-radius: var(--rounded-sm);
  background: transparent;
  color: var(--text-muted);
}

.dock-tab-close:hover {
  background-color: var(--bg-btn-tonal-hover);
  color: var(--text-primary);
}

.dock-header-actions {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  flex-shrink: 0;
}

.dock-icon-btn {
  width: 28px;
  height: 28px;
  min-width: 28px;
  min-height: 28px;
  padding: 0;
}

.dock-body {
  flex: 1;
  min-height: 0;
  display: flex;
  flex-direction: column;
  background-color: var(--bg-terminal);
}

.dock-toolbar {
  padding: 8px 12px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
  background-color: var(--bg-field);
  border-bottom: 1px solid var(--color-border-subtle);
}

.dock-toolbar-meta {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.dock-subtitle {
  font-size: var(--text-caption);
  color: var(--text-muted);
}

.dock-toolbar-controls {
  display: inline-flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}

.dock-shell-wrap {
  display: inline-flex;
  align-items: center;
}

.dock-shell-select {
  width: auto;
  min-width: 170px;
  height: 28px;
  padding: 0 8px;
  font-size: 11px;
}

.dock-user-form {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.dock-user-input {
  width: 132px;
  height: 28px;
  font-size: 11px;
}

.dock-softkeys {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}

.dock-alert {
  margin: 8px 12px 0;
}

.dock-viewport {
  flex: 1;
  min-height: 0;
  padding: 8px 12px;
  overflow: hidden;
}

.dock-xterm-host {
  width: 100%;
  height: 100%;
}

@media (max-width: 767.98px) {
  .terminal-dock {
    bottom: var(--mobile-bar-height);
  }

  .terminal-dock .dock-icon-btn {
    width: 28px;
    height: 28px;
    min-width: 28px;
    min-height: 28px;
    padding: 0;
  }

  .terminal-dock .dock-softkey,
  .terminal-dock .dock-toolbar-controls .btn-xs {
    min-height: 36px;
    height: 36px;
    padding: 0 12px;
  }
}
</style>
