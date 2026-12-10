//! Triple-gated Host PTY runner (`kill_on_drop`, `30m` hard cap, zero `unsafe`, stream helpers).

use std::collections::{HashSet, VecDeque};
use std::path::Path;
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
    let initial_pgid = child_pgid(&child);
    let mut pgid_guard = ChildPgidDropGuard::from_pgid(initial_pgid);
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
                reap_child(&mut child, initial_pgid).await;
                break (-1, true);
            }
            () = &mut deadline => {
                reap_child(&mut child, initial_pgid).await;
                break (-1, true);
            }
            inbound = rx.recv() => {
                match inbound {
                    Some(frame) if frame.kind == FrameKind::StreamClose => {
                        reap_child(&mut child, initial_pgid).await;
                        break (-1, true);
                    }
                    Some(frame) if frame.kind == FrameKind::StreamData => {
                        handle_terminal_stdin(&frame.payload, &mut stdin_pipe).await;
                    }
                    Some(_) => {}
                    None => {
                        reap_child(&mut child, initial_pgid).await;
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
    // Disarm immediately after child exit/reap BEFORE draining pipes or sending frames
    // so an already-reaped PID can never be reused and accidentally signaled on drop.
    pgid_guard.disarm();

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

const MAX_DESCENDANT_PIDS: usize = 64;
const MAX_DESCENDANT_DEPTH: usize = 4;

/// Parses `(ppid, pgrp)` from Linux `/proc/<pid>/stat`, safely handling spaces or `)` inside `comm`.
pub fn parse_proc_stat_ppid_and_pgid(raw: &str) -> Option<(i32, i32)> {
    let close_paren = raw.rfind(')')?;
    let after = raw.get(close_paren + 1..)?;
    let mut fields = after.split_ascii_whitespace();
    let _state = fields.next()?;
    let ppid = fields.next()?.parse::<i32>().ok()?;
    let pgrp = fields.next()?.parse::<i32>().ok()?;
    if ppid < 0 || pgrp <= 0 {
        return None;
    }
    Some((ppid, pgrp))
}

/// Discovers distinct descendant process group IDs (`pgrp`) spawned under `root_pid` (including
/// `setsid()` children such as `/usr/bin/script` -> `bash -i`), excluding PID `<= 1`, `root_pid`, and `self_pgid`.
pub fn discover_descendant_pgids_in_proc_root(
    proc_root: &Path,
    root_pid: i32,
    self_pgid: Option<i32>,
) -> Vec<i32> {
    if root_pid <= 1 {
        return Vec::new();
    }
    let mut visited: HashSet<i32> = HashSet::with_capacity(16);
    visited.insert(root_pid);
    let mut queue: VecDeque<(i32, usize)> = VecDeque::with_capacity(16);
    queue.push_back((root_pid, 0));
    let mut pgids: Vec<i32> = Vec::new();
    let mut proc_scan_cache: Option<Vec<(i32, i32, i32)>> = None;

    while let Some((pid, depth)) = queue.pop_front() {
        if depth >= MAX_DESCENDANT_DEPTH || visited.len() >= MAX_DESCENDANT_PIDS {
            continue;
        }
        let mut children = read_proc_task_children(proc_root, pid);
        if children.is_empty() {
            let scan = proc_scan_cache.get_or_insert_with(|| scan_proc_stat_table(proc_root));
            for &(cand_pid, cand_ppid, _) in scan.iter() {
                if cand_ppid == pid {
                    children.push(cand_pid);
                }
            }
        }
        for child_pid in children {
            if child_pid <= 1 || !visited.insert(child_pid) {
                continue;
            }
            let child_pgrp = proc_scan_cache
                .as_ref()
                .and_then(|rows| {
                    rows.iter()
                        .find(|&&(p, _, _)| p == child_pid)
                        .map(|&(_, _, pg)| pg)
                })
                .or_else(|| {
                    std::fs::read_to_string(proc_root.join(child_pid.to_string()).join("stat"))
                        .ok()
                        .and_then(|raw| parse_proc_stat_ppid_and_pgid(&raw))
                        .map(|(_, pg)| pg)
                });
            if let Some(pgrp) = child_pgrp
                && pgrp > 1
                && pgrp != root_pid
                && Some(pgrp) != self_pgid
                && !pgids.contains(&pgrp)
            {
                pgids.push(pgrp);
            }
            if visited.len() < MAX_DESCENDANT_PIDS {
                queue.push_back((child_pid, depth + 1));
            }
        }
    }
    pgids
}

fn read_proc_task_children(proc_root: &Path, pid: i32) -> Vec<i32> {
    let mut out = Vec::new();
    let task_dir = proc_root.join(pid.to_string()).join("task");
    let Ok(entries) = std::fs::read_dir(task_dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let Ok(raw) = std::fs::read_to_string(entry.path().join("children")) else {
            continue;
        };
        for tok in raw.split_ascii_whitespace() {
            if let Ok(cpid) = tok.parse::<i32>()
                && cpid > 1
            {
                out.push(cpid);
            }
        }
    }
    out
}

fn scan_proc_stat_table(proc_root: &Path) -> Vec<(i32, i32, i32)> {
    let mut rows = Vec::new();
    let Ok(entries) = std::fs::read_dir(proc_root) else {
        return rows;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = name_str.parse::<i32>() else {
            continue;
        };
        if pid <= 1 {
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        if let Some((ppid, pgrp)) = parse_proc_stat_ppid_and_pgid(&raw) {
            rows.push((pid, ppid, pgrp));
        }
    }
    rows
}

#[cfg(unix)]
fn collect_target_pgids(root_pgid: rustix::process::Pid) -> Vec<rustix::process::Pid> {
    let mut targets = vec![root_pgid];
    #[cfg(target_os = "linux")]
    {
        let proc_root = Path::new("/proc");
        let self_pgid = std::fs::read_to_string(proc_root.join("self/stat"))
            .ok()
            .and_then(|s| parse_proc_stat_ppid_and_pgid(&s))
            .map(|(_, pg)| pg);
        for raw_pgid in
            discover_descendant_pgids_in_proc_root(proc_root, root_pgid.as_raw_pid(), self_pgid)
        {
            if let Some(pid) = rustix::process::Pid::from_raw(raw_pgid)
                && !targets.contains(&pid)
            {
                targets.push(pid);
            }
        }
    }
    targets
}

/// Opaque handle holding a child's initial Unix process-group ID (captured before `child.wait()`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct ChildPgid {
    #[cfg(unix)]
    pgid: Option<rustix::process::Pid>,
}

/// Captures a child's initial process-group ID (equal to its PID under `process_group(0)`) BEFORE `child.wait()`.
pub(crate) fn child_pgid(child: &Child) -> ChildPgid {
    #[cfg(unix)]
    {
        ChildPgid {
            pgid: child
                .id()
                .and_then(|raw| i32::try_from(raw).ok())
                .and_then(rustix::process::Pid::from_raw),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = child;
        ChildPgid {}
    }
}

/// RAII drop guard ensuring an abandoned Unix child process group (`-pgid`) and any `setsid()` descendant PGIDs
/// are killed if the driving task is cancelled.
pub(crate) struct ChildPgidDropGuard {
    #[cfg(unix)]
    pgid: Option<rustix::process::Pid>,
}

impl ChildPgidDropGuard {
    pub(crate) fn from_pgid(pgid: ChildPgid) -> Self {
        #[cfg(unix)]
        {
            Self { pgid: pgid.pgid }
        }
        #[cfg(not(unix))]
        {
            let _ = pgid;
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
        if let Some(pgid) = self.pgid.take() {
            // Discover descendant PGIDs BEFORE signaling `pgid` so `/proc` parent links stay intact.
            for target in collect_target_pgids(pgid) {
                if let Err(err) =
                    rustix::process::kill_process_group(target, rustix::process::Signal::KILL)
                    && err != rustix::io::Errno::SRCH
                {
                    tracing::debug!(
                        pgid = target.as_raw_pid(),
                        error = %err,
                        "drop-guard SIGKILL process group failed"
                    );
                }
            }
        }
    }
}

/// Reaps a child process, its Unix process group (`-pgid`), and any Linux `setsid()` descendant PGIDs
/// (`SIGTERM` -> `500ms` poll -> `SIGKILL` + `wait`), even if `child.wait()` already cleared `child.id()`.
pub(crate) async fn reap_child_process_group(child: &mut Child, initial_pgid: ChildPgid) {
    let already_exited = child.id().is_none();

    #[cfg(unix)]
    {
        if let Some(pgid) = child_pgid(child).pgid.or(initial_pgid.pgid) {
            let grace_deadline = std::time::Instant::now() + CHILD_PGID_REAP_GRACE;
            let targets = collect_target_pgids(pgid);
            for &target in &targets {
                if let Err(err) =
                    rustix::process::kill_process_group(target, rustix::process::Signal::TERM)
                    && err != rustix::io::Errno::SRCH
                {
                    tracing::debug!(
                        pgid = target.as_raw_pid(),
                        error = %err,
                        "SIGTERM child process group failed"
                    );
                }
            }

            let child_reaped = if already_exited {
                true
            } else {
                let wait_budget =
                    grace_deadline.saturating_duration_since(std::time::Instant::now());
                matches!(
                    tokio::time::timeout(wait_budget, child.wait()).await,
                    Ok(Ok(_))
                )
            };

            if child_reaped {
                loop {
                    let all_gone = targets.iter().all(|&target| {
                        rustix::process::test_kill_process_group(target)
                            == Err(rustix::io::Errno::SRCH)
                    });
                    if all_gone {
                        return;
                    }
                    let remaining =
                        grace_deadline.saturating_duration_since(std::time::Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    tokio::time::sleep(remaining.min(CHILD_PGID_REAP_POLL)).await;
                }
            }

            for &target in &targets {
                if let Err(err) =
                    rustix::process::kill_process_group(target, rustix::process::Signal::KILL)
                    && err != rustix::io::Errno::SRCH
                {
                    tracing::debug!(
                        pgid = target.as_raw_pid(),
                        error = %err,
                        "SIGKILL child process group failed"
                    );
                }
            }
            if child_reaped {
                return;
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = (initial_pgid, CHILD_PGID_REAP_GRACE, CHILD_PGID_REAP_POLL);
    }

    if !already_exited {
        if let Err(err) = child.kill().await {
            tracing::debug!(error = %err, "child kill on teardown");
        }
        if let Err(err) = child.wait().await {
            tracing::debug!(error = %err, "child reap wait on teardown");
        }
    }
}

async fn reap_child(child: &mut Child, initial_pgid: ChildPgid) {
    reap_child_process_group(child, initial_pgid).await;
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
