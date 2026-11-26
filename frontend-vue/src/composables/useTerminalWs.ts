import { onUnmounted, ref } from 'vue';
import { base64ToUtf8, utf8ToBase64 } from '@/utils/format';

export type TerminalStatus = 'idle' | 'connecting' | 'connected' | 'closed' | 'error';

interface TerminalFrame {
  type: 'stdin' | 'resize' | 'stdout' | 'stderr' | 'exit';
  data_b64?: string;
  cols?: number;
  rows?: number;
  code?: number;
}

const MAX_OUTPUT_CHARS = 60_000;

export function useTerminalWs(defaultTimeoutSecs: number, idleResetOnActivity: boolean) {
  const status = ref<TerminalStatus>('idle');
  const output = ref('');
  const error = ref<string | null>(null);
  const exitCode = ref<number | null>(null);
  const remainingSecs = ref(defaultTimeoutSecs);

  let socket: WebSocket | null = null;
  let countdownTimer: ReturnType<typeof setInterval> | null = null;

  function appendOutput(chunk: string): void {
    const next = output.value + chunk;
    output.value =
      next.length > MAX_OUTPUT_CHARS ? next.slice(next.length - MAX_OUTPUT_CHARS) : next;
  }

  function stopTimer(): void {
    if (countdownTimer) {
      clearInterval(countdownTimer);
      countdownTimer = null;
    }
  }

  function resetCountdown(): void {
    remainingSecs.value = defaultTimeoutSecs;
  }

  function startCountdown(): void {
    stopTimer();
    resetCountdown();
    countdownTimer = setInterval(() => {
      if (remainingSecs.value > 0) {
        remainingSecs.value -= 1;
      } else {
        disconnect();
      }
    }, 1000);
  }

  function disconnect(): void {
    stopTimer();
    if (socket) {
      socket.onopen = null;
      socket.onmessage = null;
      socket.onerror = null;
      socket.onclose = null;
      if (socket.readyState === 0 || socket.readyState === 1) {
        socket.close();
      }
      socket = null;
    }
    if (status.value === 'connected' || status.value === 'connecting') {
      status.value = 'closed';
    }
  }

  function connect(wsUrl: string, ticket?: string): void {
    disconnect();
    output.value = '';
    error.value = null;
    exitCode.value = null;
    status.value = 'connecting';

    const trimmedTicket = ticket?.trim();
    const protocols = trimmedTicket
      ? ['k8sagents-v1', `k8sagents-ticket.${trimmedTicket}`]
      : ['k8sagents-v1'];
    const ws = new WebSocket(wsUrl, protocols);
    socket = ws;

    ws.onopen = () => {
      status.value = 'connected';
      startCountdown();
    };

    ws.onmessage = (event: MessageEvent) => {
      if (typeof event.data !== 'string') return;
      try {
        const frame = JSON.parse(event.data) as TerminalFrame;
        if (idleResetOnActivity) resetCountdown();
        if ((frame.type === 'stdout' || frame.type === 'stderr') && frame.data_b64) {
          appendOutput(base64ToUtf8(frame.data_b64));
        } else if (frame.type === 'exit') {
          exitCode.value = typeof frame.code === 'number' ? frame.code : 0;
          appendOutput(`\n[process exited with code ${exitCode.value}]\n`);
          disconnect();
        }
      } catch {
        // Ignore malformed terminal frames.
      }
    };

    ws.onerror = () => {
      status.value = 'error';
      error.value = 'Terminal WebSocket connection failed.';
      stopTimer();
    };

    ws.onclose = () => {
      stopTimer();
      if (status.value !== 'error') {
        status.value = 'closed';
      }
    };
  }

  function sendStdin(text: string): void {
    if (!socket || socket.readyState !== 1) return;
    if (idleResetOnActivity) resetCountdown();
    socket.send(
      JSON.stringify({
        type: 'stdin',
        data_b64: utf8ToBase64(text),
      }),
    );
  }

  function sendResize(cols: number, rows: number): void {
    if (!socket || socket.readyState !== 1) return;
    socket.send(
      JSON.stringify({
        type: 'resize',
        cols: Math.max(1, Math.min(500, Math.round(cols))),
        rows: Math.max(1, Math.min(500, Math.round(rows))),
      }),
    );
  }

  onUnmounted(() => {
    disconnect();
  });

  return {
    status,
    output,
    error,
    exitCode,
    remainingSecs,
    connect,
    disconnect,
    sendStdin,
    sendResize,
  };
}
