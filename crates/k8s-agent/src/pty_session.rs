//! Triple-gated Host PTY runner (`kill_on_drop`, `30m` hard cap, zero `unsafe`, stream helpers).

use std::process::Stdio;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{
    AgentResponse, ErrorCode, FrameKind, InStreamRedactor, MAX_TERMINAL_STDIN_B64_LEN,
    MAX_TUNNEL_FRAME_BYTES, TUNNEL_PROTOCOL_VERSION, TerminalStreamFrame, TunnelFrame,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::config::{CHILD_PGID_REAP_GRACE, CHILD_PGID_REAP_POLL, collect_safe_child_env};
use crate::dispatcher::StreamRegistry;

pub const DEFAULT_PTY_MAX_DURATION: Duration = Duration::from_secs(30 * 60);
const PIPE_CHUNK_BYTES: usize = 8 * 1024;
const MAX_STDIN_DECODE_BYTES: usize = 64 * 1024;

/// Child command specification for host shell streaming.
#[derive(Debug, Clone)]
pub struct PtyCommandSpec {
    pub program: String,
    pub args: Vec<String>,
}

impl PtyCommandSpec {
    /// Selects interactive shell binary on Unix without invoking `sh -c`.
    pub fn default_host_shell() -> Option<Self> {
        #[cfg(unix)]
        {
            use std::path::Path;
            let shell = if Path::new("/bin/bash").exists() {
                "/bin/bash"
            } else {
                "/bin/sh"
            };
            if Path::new("/usr/bin/script").exists() {
                return Some(Self {
                    program: "/usr/bin/script".to_owned(),
                    args: vec![
                        "-qefc".to_owned(),
                        format!("{shell} -i"),
                        "/dev/null".to_owned(),
                    ],
                });
            }
            if Path::new("/bin/script").exists() {
                return Some(Self {
                    program: "/bin/script".to_owned(),
                    args: vec![
                        "-qefc".to_owned(),
                        format!("{shell} -i"),
                        "/dev/null".to_owned(),
                    ],
                });
            }
            Some(Self {
                program: shell.to_owned(),
                args: vec!["-i".to_owned()],
            })
        }
        #[cfg(not(unix))]
        {
            None
        }
    }
}

/// Parameters controlling an interactive Host PTY launch.
#[derive(Debug, Clone, Copy)]
pub struct PtyOpenOpts<'a> {
    pub host_shell_enabled: bool,
    pub cols: u16,
    pub rows: u16,
    pub max_duration: Duration,
    pub cmd_override: Option<&'a PtyCommandSpec>,
}

/// Opens a Host PTY stream ONLY if `host_shell_enabled == true`, enforcing `max_duration` & reap.
pub async fn open_host_pty(
    stream_id: u64,
    opts: PtyOpenOpts<'_>,
    outbound: mpsc::Sender<TunnelFrame>,
    streams: &StreamRegistry,
) -> AgentResponse {
    if !opts.host_shell_enabled {
        return AgentResponse::Error {
            code: ErrorCode::HostShellDisabled,
            message: "HOST_SHELL_DISABLED: AGENT_ENABLE_HOST_SHELL is false".to_owned(),
        };
    }

    let Some(spec) = opts
        .cmd_override
        .cloned()
        .or_else(PtyCommandSpec::default_host_shell)
    else {
        return AgentResponse::Error {
            code: ErrorCode::AgentUnreachable,
            message: "RUNTIME_UNAVAILABLE: interactive host shell is unsupported on this OS"
                .to_owned(),
        };
    };

    let (cols, rows) = TerminalStreamFrame::clamped_dims(opts.cols, opts.rows);
    let max_duration = opts.max_duration;
    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.args).env_clear();
    for (k, v) in collect_safe_child_env() {
        cmd.env(k, v);
    }
    cmd.env("TERM", "xterm-256color")
        .env("COLUMNS", cols.to_string())
        .env("LINES", rows.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);

    let (rx, cancel) = streams.register(stream_id, 128);
    let child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            streams.remove(stream_id);
            return AgentResponse::Error {
                code: ErrorCode::InternalError,
                message: format!("failed to start host shell: {err}"),
            };
        }
    };

    let reg = streams.clone();
    tokio::spawn(async move {
        drive_child_stream(stream_id, child, max_duration, outbound, rx, cancel, reg).await;
    });

    AgentResponse::StreamOpened { stream_id }
}

async fn drive_child_stream(
    stream_id: u64,
    mut child: Child,
    max_duration: Duration,
    outbound: mpsc::Sender<TunnelFrame>,
    mut rx: mpsc::Receiver<TunnelFrame>,
    cancel: CancellationToken,
    streams: StreamRegistry,
) {
    let _pgid_guard = ChildPgidDropGuard::from_child(&child);
    let mut stdin_pipe = child.stdin.take();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let out_tx = outbound.clone();
    let mut stdout_task = tokio::spawn(async move {
        if let Some(r) = stdout_pipe {
            forward_stream_reader(stream_id, r, true, out_tx).await;
        }
    });

    let err_tx = outbound.clone();
    let mut stderr_task = tokio::spawn(async move {
        if let Some(r) = stderr_pipe {
            forward_stream_reader(stream_id, r, false, err_tx).await;
        }
    });

    let deadline = tokio::time::sleep(max_duration);
    tokio::pin!(deadline);

    let (exit_code, killed) = loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                reap_child(&mut child).await;
                break (-1, true);
            }
            () = &mut deadline => {
                reap_child(&mut child).await;
                break (-1, true);
            }
            inbound = rx.recv() => {
                match inbound {
                    Some(frame) if frame.kind == FrameKind::StreamClose => {
                        reap_child(&mut child).await;
                        break (-1, true);
                    }
                    Some(frame) if frame.kind == FrameKind::StreamData => {
                        handle_terminal_stdin(&frame.payload, &mut stdin_pipe).await;
                    }
                    Some(_) => {}
                    None => {
                        reap_child(&mut child).await;
                        break (-1, true);
                    }
                }
            }
            wait_res = child.wait() => {
                let code = wait_res.ok().and_then(|s| s.code()).unwrap_or(-1);
                break (code, false);
            }
        }
    };

    drop(stdin_pipe);
    let drain_budget = if killed {
        Duration::from_millis(50)
    } else {
        Duration::from_millis(500)
    };
    if tokio::time::timeout(drain_budget, &mut stdout_task)
        .await
        .is_err()
    {
        stdout_task.abort();
    }
    if tokio::time::timeout(drain_budget, &mut stderr_task)
        .await
        .is_err()
    {
        stderr_task.abort();
    }

    send_terminal_exit(stream_id, exit_code, &outbound).await;
    send_stream_close(stream_id, &outbound).await;
    streams.remove(stream_id);
}

async fn handle_terminal_stdin(payload: &[u8], stdin_pipe: &mut Option<ChildStdin>) {
    let Ok(frame) = serde_json::from_slice::<TerminalStreamFrame>(payload) else {
        return;
    };
    match frame {
        TerminalStreamFrame::Stdin { data_b64 } => {
            if data_b64.len() > MAX_TERMINAL_STDIN_B64_LEN {
                return;
            }
            let Ok(bytes) = B64.decode(data_b64.as_bytes()) else {
                return;
            };
            if bytes.len() > MAX_STDIN_DECODE_BYTES {
                return;
            }
            if let Some(stdin) = stdin_pipe.as_mut() {
                if let Err(err) = stdin.write_all(&bytes).await {
                    tracing::debug!(error = %err, "host shell stdin write failed");
                    *stdin_pipe = None;
                } else if let Err(err) = stdin.flush().await {
                    tracing::debug!(error = %err, "host shell stdin flush failed");
                }
            }
        }
        TerminalStreamFrame::Resize { cols, rows } => {
            let _clamped = TerminalStreamFrame::clamped_dims(cols, rows);
        }
        TerminalStreamFrame::Stdout { .. }
        | TerminalStreamFrame::Stderr { .. }
        | TerminalStreamFrame::Exit { .. } => {}
    }
}

/// RAII drop guard ensuring an abandoned Unix child process group (`-pgid`) is killed if its driving task is cancelled.
pub(crate) struct ChildPgidDropGuard {
    #[cfg(unix)]
    pgid: Option<rustix::process::Pid>,
}

impl ChildPgidDropGuard {
    pub(crate) fn from_child(child: &Child) -> Self {
        #[cfg(unix)]
        {
            let pgid = child
                .id()
                .and_then(|raw| i32::try_from(raw).ok())
                .and_then(rustix::process::Pid::from_raw);
            Self { pgid }
        }
        #[cfg(not(unix))]
        {
            let _ = child;
            Self {}
        }
    }

    pub(crate) fn disarm(&mut self) {
        #[cfg(unix)]
        {
            self.pgid = None;
        }
    }
}

impl Drop for ChildPgidDropGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(pgid) = self.pgid.take()
            && let Err(err) =
                rustix::process::kill_process_group(pgid, rustix::process::Signal::KILL)
            && err != rustix::io::Errno::SRCH
        {
            tracing::debug!(pgid = pgid.as_raw_pid(), error = %err, "drop-guard SIGKILL process group failed");
        }
    }
}

/// Reaps a child process and its entire Unix process group (`SIGTERM` -> `500ms` poll -> `SIGKILL` + `wait`).
pub(crate) async fn reap_child_process_group(child: &mut Child) {
    #[cfg(unix)]
    {
        if let Some(pgid) = child
            .id()
            .and_then(|raw| i32::try_from(raw).ok())
            .and_then(rustix::process::Pid::from_raw)
        {
            let grace_deadline = std::time::Instant::now() + CHILD_PGID_REAP_GRACE;
            if let Err(err) =
                rustix::process::kill_process_group(pgid, rustix::process::Signal::TERM)
            {
                tracing::debug!(pgid = pgid.as_raw_pid(), error = %err, "SIGTERM child process group failed");
            }

            let wait_budget = grace_deadline.saturating_duration_since(std::time::Instant::now());
            let child_reaped = matches!(
                tokio::time::timeout(wait_budget, child.wait()).await,
                Ok(Ok(_))
            );

            if child_reaped {
                loop {
                    match rustix::process::test_kill_process_group(pgid) {
                        Err(rustix::io::Errno::SRCH) => return,
                        Ok(()) | Err(_) => {
                            let remaining =
                                grace_deadline.saturating_duration_since(std::time::Instant::now());
                            if remaining.is_zero() {
                                break;
                            }
                            tokio::time::sleep(remaining.min(CHILD_PGID_REAP_POLL)).await;
                        }
                    }
                }
            }

            if let Err(err) =
                rustix::process::kill_process_group(pgid, rustix::process::Signal::KILL)
            {
                tracing::debug!(pgid = pgid.as_raw_pid(), error = %err, "SIGKILL child process group failed");
            }
            if child_reaped {
                return;
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = (CHILD_PGID_REAP_GRACE, CHILD_PGID_REAP_POLL);
    }

    if let Err(err) = child.kill().await {
        tracing::debug!(error = %err, "child kill on teardown");
    }
    if let Err(err) = child.wait().await {
        tracing::debug!(error = %err, "child reap wait on teardown");
    }
}

async fn reap_child(child: &mut Child) {
    reap_child_process_group(child).await;
}

async fn forward_stream_reader<R: AsyncRead + Unpin>(
    stream_id: u64,
    mut reader: R,
    is_stdout: bool,
    outbound: mpsc::Sender<TunnelFrame>,
) {
    let mut redactor = InStreamRedactor::new();
    let mut buf = vec![0u8; PIPE_CHUNK_BYTES];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let scrubbed = redactor.redact_chunk(&buf[..n]);
                if !scrubbed.is_empty()
                    && !send_terminal_bytes(stream_id, is_stdout, &scrubbed, &outbound).await
                {
                    return;
                }
            }
        }
    }
    let tail = redactor.finish();
    if !tail.is_empty() && !send_terminal_bytes(stream_id, is_stdout, &tail, &outbound).await {
        tracing::debug!(stream_id, "stream closed before final redacted tail");
    }
}

pub(crate) async fn send_terminal_bytes(
    stream_id: u64,
    is_stdout: bool,
    raw: &[u8],
    outbound: &mpsc::Sender<TunnelFrame>,
) -> bool {
    let data_b64 = B64.encode(raw);
    let msg = if is_stdout {
        TerminalStreamFrame::Stdout { data_b64 }
    } else {
        TerminalStreamFrame::Stderr { data_b64 }
    };
    let Ok(payload) = serde_json::to_vec(&msg) else {
        return false;
    };
    if payload.len() > MAX_TUNNEL_FRAME_BYTES {
        return false;
    }
    let frame = TunnelFrame {
        version: TUNNEL_PROTOCOL_VERSION,
        stream_id,
        kind: FrameKind::StreamData,
        payload,
    };
    outbound.send(frame).await.is_ok()
}

pub(crate) async fn send_terminal_exit(
    stream_id: u64,
    code: i32,
    outbound: &mpsc::Sender<TunnelFrame>,
) {
    if let Ok(payload) = serde_json::to_vec(&TerminalStreamFrame::Exit { code }) {
        let frame = TunnelFrame {
            version: TUNNEL_PROTOCOL_VERSION,
            stream_id,
            kind: FrameKind::StreamData,
            payload,
        };
        if let Err(err) = outbound.send(frame).await {
            tracing::debug!(stream_id, error = %err, "failed to send terminal exit frame");
        }
    }
}

pub(crate) async fn send_stream_close(stream_id: u64, outbound: &mpsc::Sender<TunnelFrame>) {
    let frame = TunnelFrame {
        version: TUNNEL_PROTOCOL_VERSION,
        stream_id,
        kind: FrameKind::StreamClose,
        payload: Vec::new(),
    };
    if let Err(err) = outbound.send(frame).await {
        tracing::debug!(stream_id, error = %err, "failed to send stream close frame");
    }
}
