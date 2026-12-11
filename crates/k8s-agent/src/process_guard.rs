//! Unified zero-`unsafe` process-group drop guard, PGID reaping, and bounded streaming subprocess runner.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
#[cfg(any(unix, test))]
use std::time::Instant;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{
    AgentResponse, ErrorCode, InStreamRedactor, MAX_STREAM_LABEL_LEN, MAX_STREAM_MESSAGE_LEN,
    MAX_STREAM_PHASE_LEN, STREAM_BINARY_CHUNK_MAX_BYTES, STREAM_TEXT_CHUNK_MAX_BYTES, StreamFd,
    StreamOutputChunk,
};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::{Child, Command};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::config::{
    CHILD_PGID_REAP_POLL, DEFAULT_PROCESS_GROUP_KILL_GRACE, STREAM_COALESCE_FLUSH_BYTES,
    STREAM_COALESCE_INTERVAL, STREAM_PIPE_DRAIN_KILLED, STREAM_PIPE_DRAIN_NORMAL,
    collect_minimal_systemd_env, collect_safe_child_env,
};

const PIPE_READ_SCRATCH_BYTES: usize = 8 * 1024;
const MIN_LITERAL_SECRET_LEN: usize = 4;
const MAX_DESCENDANT_PIDS: usize = 64;
const MAX_DESCENDANT_DEPTH: usize = 4;

/// Unix process group ID wrapper (`rustix::process::Pid` on Unix; no-op placeholder elsewhere).
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChildPgid(pub rustix::process::Pid);

#[cfg(not(unix))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChildPgid(pub u32);

/// Extracts the child process group ID when spawned with `.process_group(0)` (so `pgid == pid`).
pub fn child_pgid(child: &Child) -> Option<ChildPgid> {
    #[cfg(unix)]
    {
        child
            .id()
            .and_then(|raw| i32::try_from(raw).ok())
            .and_then(rustix::process::Pid::from_raw)
            .map(ChildPgid)
    }
    #[cfg(not(unix))]
    {
        child.id().map(ChildPgid)
    }
}

/// Drop guard guaranteeing the entire child process group (`-pgid`) receives `SIGKILL`
/// if an async streaming/batch future is aborted, dropped, or panics before clean reaping.
pub struct ChildPgidDropGuard {
    pgid: Option<ChildPgid>,
}

impl ChildPgidDropGuard {
    pub fn new(pgid: Option<ChildPgid>) -> Self {
        Self { pgid }
    }

    pub fn disarm(&mut self) {
        self.pgid = None;
    }
}

impl Drop for ChildPgidDropGuard {
    fn drop(&mut self) {
        let Some(pgid) = self.pgid.take() else {
            return;
        };
        #[cfg(unix)]
        {
            let root_pid = u32::try_from(pgid.0.as_raw_nonzero().get()).unwrap_or(0);
            for target in collect_target_pgids_blocking(root_pid, Some(pgid)) {
                let _ = rustix::process::kill_process_group(target, rustix::process::Signal::KILL);
            }
        }
        #[cfg(not(unix))]
        {
            let _ = pgid;
        }
    }
}

/// Parses `(ppid, pgrp)` from a Linux `/proc/<pid>/stat` line (handling spaces/parens inside `(comm)`).
pub fn parse_proc_stat_ppid_and_pgid(stat: &str) -> Option<(u32, i32)> {
    let close_paren = stat.rfind(')')?;
    let rest = stat.get(close_paren + 1..)?.trim_start();
    let mut fields = rest.split_whitespace();
    let _state = fields.next()?;
    let ppid = fields.next()?.parse::<u32>().ok()?;
    let pgrp = fields.next()?.parse::<i32>().ok()?;
    if pgrp <= 0 {
        return None;
    }
    Some((ppid, pgrp))
}

struct ProcStatTable {
    children_by_ppid: HashMap<u32, Vec<u32>>,
    pgrp_by_pid: HashMap<u32, i32>,
}

/// Discovers distinct descendant process group IDs (`pgrp > 1`) under `proc_root` for `root_pid`,
/// excluding `root_pid`'s own PGID and `exclude_self_pgid` (so the agent can NEVER signal PID/PGID 1 or itself).
/// Uses the Linux `/proc/<pid>/task/*/children` fast path first, falling back to a bounded `/proc/*/stat` scan.
pub fn discover_descendant_pgids_in_proc_root(
    proc_root: &Path,
    root_pid: u32,
    exclude_self_pgid: Option<i32>,
) -> Vec<i32> {
    if root_pid <= 1 {
        return Vec::new();
    }

    let root_pgid = read_proc_stat_ppid_and_pgid(proc_root, root_pid).map(|(_, pgrp)| pgrp);
    let mut stat_table: Option<ProcStatTable> = None;
    let mut queue: VecDeque<(u32, usize)> = VecDeque::new();
    let mut visited: HashSet<u32> = HashSet::new();
    let mut pgids: BTreeSet<i32> = BTreeSet::new();

    visited.insert(root_pid);
    queue.push_back((root_pid, 0));

    while let Some((pid, depth)) = queue.pop_front() {
        if depth >= MAX_DESCENDANT_DEPTH || visited.len() >= MAX_DESCENDANT_PIDS {
            continue;
        }

        let mut children = read_proc_task_children(proc_root, pid);
        if children.is_empty() {
            let tbl = stat_table.get_or_insert_with(|| scan_proc_stat_table(proc_root));
            if let Some(found) = tbl.children_by_ppid.get(&pid) {
                children.extend(found.iter().copied());
            }
        }

        for child_pid in children {
            if child_pid <= 1 || visited.len() >= MAX_DESCENDANT_PIDS || !visited.insert(child_pid)
            {
                continue;
            }
            let pgrp = stat_table
                .as_ref()
                .and_then(|tbl| tbl.pgrp_by_pid.get(&child_pid).copied())
                .or_else(|| read_proc_stat_ppid_and_pgid(proc_root, child_pid).map(|(_, g)| g));
            if let Some(pgrp) = pgrp
                && pgrp > 1
                && root_pgid != Some(pgrp)
                && exclude_self_pgid != Some(pgrp)
            {
                pgids.insert(pgrp);
            }
            queue.push_back((child_pid, depth + 1));
        }
    }

    pgids.into_iter().collect()
}

fn read_proc_stat_ppid_and_pgid(proc_root: &Path, pid: u32) -> Option<(u32, i32)> {
    let stat = std::fs::read_to_string(proc_root.join(pid.to_string()).join("stat")).ok()?;
    parse_proc_stat_ppid_and_pgid(&stat)
}

fn read_proc_task_children(proc_root: &Path, pid: u32) -> Vec<u32> {
    let task_dir = proc_root.join(pid.to_string()).join("task");
    let Ok(entries) = std::fs::read_dir(&task_dir) else {
        return Vec::new();
    };
    let mut children = Vec::new();
    for entry in entries.flatten() {
        let Ok(raw) = std::fs::read_to_string(entry.path().join("children")) else {
            continue;
        };
        for tok in raw.split_whitespace() {
            if let Ok(cpid) = tok.parse::<u32>()
                && cpid > 1
            {
                children.push(cpid);
                if children.len() >= MAX_DESCENDANT_PIDS {
                    return children;
                }
            }
        }
    }
    children
}

fn scan_proc_stat_table(proc_root: &Path) -> ProcStatTable {
    let mut children_by_ppid: HashMap<u32, Vec<u32>> = HashMap::new();
    let mut pgrp_by_pid: HashMap<u32, i32> = HashMap::new();
    let Ok(entries) = std::fs::read_dir(proc_root) else {
        return ProcStatTable {
            children_by_ppid,
            pgrp_by_pid,
        };
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        let Some((ppid, pgrp)) = parse_proc_stat_ppid_and_pgid(&stat) else {
            continue;
        };
        pgrp_by_pid.insert(pid, pgrp);
        children_by_ppid.entry(ppid).or_default().push(pid);
    }
    ProcStatTable {
        children_by_ppid,
        pgrp_by_pid,
    }
}

#[cfg(unix)]
fn collect_target_pgids_blocking(
    root_pid: u32,
    pgid: Option<ChildPgid>,
) -> Vec<rustix::process::Pid> {
    let self_pgid = rustix::process::getpgrp().as_raw_nonzero().get();
    let mut target_pgids: Vec<rustix::process::Pid> = Vec::new();
    if let Some(p) = pgid {
        let raw = p.0.as_raw_nonzero().get();
        if raw > 1 && raw != self_pgid {
            target_pgids.push(p.0);
        }
    }
    if root_pid > 1 {
        for raw in
            discover_descendant_pgids_in_proc_root(Path::new("/proc"), root_pid, Some(self_pgid))
        {
            if raw > 1
                && raw != self_pgid
                && let Some(p) = rustix::process::Pid::from_raw(raw)
                && !target_pgids.contains(&p)
            {
                target_pgids.push(p);
            }
        }
    }
    target_pgids
}

#[cfg(unix)]
async fn collect_target_pgids_async(
    root_pid: u32,
    pgid: Option<ChildPgid>,
) -> Vec<rustix::process::Pid> {
    tokio::task::spawn_blocking(move || collect_target_pgids_blocking(root_pid, pgid))
        .await
        .unwrap_or_else(|_| {
            let self_pgid = rustix::process::getpgrp().as_raw_nonzero().get();
            pgid.map(|p| p.0)
                .filter(|p| {
                    let raw = p.as_raw_nonzero().get();
                    raw > 1 && raw != self_pgid
                })
                .into_iter()
                .collect()
        })
}

/// Reaps a child and its entire process group (`SIGTERM -> 3s -> SIGKILL` on Unix; `child.kill()` elsewhere).
pub async fn reap_child_process_group(child: &mut Child, pgid: Option<ChildPgid>) {
    reap_child_process_group_with_grace(child, pgid, DEFAULT_PROCESS_GROUP_KILL_GRACE).await;
}

/// Reaps a child and its entire process group with a caller-specified `SIGTERM -> SIGKILL` grace window.
pub async fn reap_child_process_group_with_grace(
    child: &mut Child,
    pgid: Option<ChildPgid>,
    grace: Duration,
) {
    #[cfg(unix)]
    {
        let root_pid = child
            .id()
            .or_else(|| pgid.and_then(|p| u32::try_from(p.0.as_raw_nonzero().get()).ok()))
            .unwrap_or(0);
        let target_pgids = collect_target_pgids_async(root_pid, pgid).await;
        for &p in &target_pgids {
            if let Err(err) = rustix::process::kill_process_group(p, rustix::process::Signal::TERM)
            {
                tracing::debug!(error = %err, "SIGTERM child process group failed");
            }
        }
        if !target_pgids.is_empty() {
            let deadline = Instant::now() + grace;
            let wait_budget = deadline.saturating_duration_since(Instant::now());
            let reaped = matches!(
                tokio::time::timeout(wait_budget, child.wait()).await,
                Ok(Ok(_))
            );
            if reaped {
                loop {
                    let any_alive = target_pgids.iter().any(|&p| {
                        !matches!(
                            rustix::process::test_kill_process_group(p),
                            Err(rustix::io::Errno::SRCH)
                        )
                    });
                    if !any_alive {
                        return;
                    }
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    tokio::time::sleep(rem.min(CHILD_PGID_REAP_POLL)).await;
                }
            }
            for &p in &target_pgids {
                if let Err(err) =
                    rustix::process::kill_process_group(p, rustix::process::Signal::KILL)
                {
                    tracing::debug!(error = %err, "SIGKILL child process group failed");
                }
            }
            if reaped {
                return;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (pgid, grace, CHILD_PGID_REAP_POLL);
    }

    if let Err(err) = child.kill().await {
        tracing::debug!(error = %err, "kill child process failed");
    }
    if let Err(err) = child.wait().await {
        tracing::debug!(error = %err, "wait reaped child process failed");
    }
}

/// Reaps any surviving background grandchildren still running in `-pgid` after the direct child already exited.
async fn reap_surviving_process_group(pgid: Option<ChildPgid>, grace: Duration) {
    #[cfg(unix)]
    {
        let Some(p) = pgid else {
            return;
        };
        let root_pid = u32::try_from(p.0.as_raw_nonzero().get()).unwrap_or(0);
        let target_pgids = collect_target_pgids_async(root_pid, pgid).await;
        let alive: Vec<rustix::process::Pid> = target_pgids
            .into_iter()
            .filter(|&g| {
                !matches!(
                    rustix::process::test_kill_process_group(g),
                    Err(rustix::io::Errno::SRCH)
                )
            })
            .collect();
        if alive.is_empty() {
            return;
        }
        for &g in &alive {
            let _ = rustix::process::kill_process_group(g, rustix::process::Signal::TERM);
        }
        let deadline = Instant::now() + grace;
        loop {
            let any_alive = alive.iter().any(|&g| {
                !matches!(
                    rustix::process::test_kill_process_group(g),
                    Err(rustix::io::Errno::SRCH)
                )
            });
            if !any_alive {
                return;
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            tokio::time::sleep(rem.min(CHILD_PGID_REAP_POLL)).await;
        }
        for &g in &alive {
            let _ = rustix::process::kill_process_group(g, rustix::process::Signal::KILL);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (pgid, grace);
    }
}

/// Error returned when emitting a [`StreamOutputChunk`] over a bounded stream channel fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamEmitError {
    /// Receiver was dropped (tunnel disconnected or stream closed).
    Closed,
    /// Consumer failed to drain the bounded channel within `AGENT_STREAM_STALL_TIMEOUT_SECS`.
    Stalled,
}

/// Monotonically-sequenced, secret-scrubbing bounded stream chunk emitter.
#[derive(Clone)]
pub struct StreamEmitter {
    tx: mpsc::Sender<StreamOutputChunk>,
    seq: Arc<AtomicU64>,
    stall_timeout: Duration,
    secret_literals: Arc<Vec<Zeroizing<String>>>,
}

impl StreamEmitter {
    pub fn new(tx: mpsc::Sender<StreamOutputChunk>, stall_timeout: Duration) -> Self {
        Self {
            tx,
            seq: Arc::new(AtomicU64::new(1)),
            stall_timeout,
            secret_literals: Arc::new(Vec::new()),
        }
    }

    /// Returns a cloned emitter sharing the same channel & monotonic sequence counter,
    /// **extending and deduplicating** existing literal secrets (wrapped in `Zeroizing<String>`).
    pub fn with_secret_literals(&self, literals: Vec<String>) -> Self {
        let mut combined: Vec<Zeroizing<String>> = self.secret_literals.iter().cloned().collect();
        for s in literals {
            if s.len() >= MIN_LITERAL_SECRET_LEN {
                combined.push(Zeroizing::new(s));
            }
        }
        combined.sort_by(|a, b| {
            b.len()
                .cmp(&a.len())
                .then_with(|| a.as_str().cmp(b.as_str()))
        });
        combined.dedup_by(|a, b| a.as_str() == b.as_str());
        Self {
            tx: self.tx.clone(),
            seq: Arc::clone(&self.seq),
            stall_timeout: self.stall_timeout,
            secret_literals: Arc::new(combined),
        }
    }

    /// Returns the maximum byte length among registered literal secrets (0 if none).
    pub(crate) fn max_secret_literal_len(&self) -> usize {
        self.secret_literals.first().map_or(0, |s| s.len())
    }

    pub fn next_seq(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::Relaxed)
    }

    pub fn stall_timeout(&self) -> Duration {
        self.stall_timeout
    }

    /// Scrubs secrets using `InStreamRedactor::redact_str` + configured literal secret replacements, removing NUL bytes.
    pub fn scrub_text(&self, raw: &str) -> String {
        let mut text = InStreamRedactor::redact_str(raw).replace('\0', "");
        self.scrub_literals_in_place(&mut text);
        text
    }

    fn scrub_literals_in_place(&self, text: &mut String) {
        for secret in self.secret_literals.iter() {
            if secret.len() >= MIN_LITERAL_SECRET_LEN && text.contains(secret.as_str()) {
                *text = text.replace(secret.as_str(), "[REDACTED]");
            }
        }
    }

    /// Sends a pre-built chunk respecting `stall_timeout` backpressure.
    pub async fn emit_chunk(&self, chunk: StreamOutputChunk) -> Result<(), StreamEmitError> {
        match tokio::time::timeout(self.stall_timeout, self.tx.send(chunk)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(StreamEmitError::Closed),
            Err(_) => Err(StreamEmitError::Stalled),
        }
    }

    /// Scrubs and emits text as one or more UTF-8-safe `StreamOutputChunk::Log` frames (`<= STREAM_TEXT_CHUNK_MAX_BYTES`).
    pub async fn emit_log(&self, fd: StreamFd, raw: &str) -> Result<(), StreamEmitError> {
        let scrubbed = self.scrub_text(raw);
        self.emit_scrubbed_log(fd, &scrubbed).await
    }

    /// Emits already-redacted text (after applying literal-secret replacement) in `<= STREAM_TEXT_CHUNK_MAX_BYTES` slices.
    pub async fn emit_scrubbed_log(
        &self,
        fd: StreamFd,
        already_redacted: &str,
    ) -> Result<(), StreamEmitError> {
        let mut clean = already_redacted.replace('\0', "");
        self.scrub_literals_in_place(&mut clean);
        if clean.is_empty() {
            return Ok(());
        }
        let mut offset = 0usize;
        while offset < clean.len() {
            let mut end = (offset + STREAM_TEXT_CHUNK_MAX_BYTES).min(clean.len());
            while end > offset && !clean.is_char_boundary(end) {
                end -= 1;
            }
            if end == offset {
                // Single UTF-8 scalar somehow exceeded chunk bound (impossible since max scalar is 4B), advance safely.
                break;
            }
            let slice = clean[offset..end].to_owned();
            offset = end;
            self.emit_chunk(StreamOutputChunk::Log {
                seq: self.next_seq(),
                fd,
                data: slice,
            })
            .await?;
        }
        Ok(())
    }

    pub async fn emit_phase(
        &self,
        phase: impl Into<String>,
        message: impl Into<String>,
    ) -> Result<(), StreamEmitError> {
        let raw_phase = phase.into();
        let clean_phase = sanitize_bounded_single_line(&raw_phase, MAX_STREAM_PHASE_LEN);
        let phase_out = if clean_phase.is_empty() {
            "step".to_owned()
        } else {
            clean_phase
        };
        let scrubbed_msg = self.scrub_text(&message.into());
        let msg = truncate_utf8_bytes(&scrubbed_msg, MAX_STREAM_MESSAGE_LEN);
        self.emit_chunk(StreamOutputChunk::Phase {
            seq: self.next_seq(),
            phase: phase_out,
            message: msg,
        })
        .await
    }

    pub async fn emit_progress(
        &self,
        current: u64,
        total: Option<u64>,
        label: impl Into<String>,
    ) -> Result<(), StreamEmitError> {
        let scrubbed = self.scrub_text(&label.into());
        let clean_label = sanitize_bounded_single_line(&scrubbed, MAX_STREAM_LABEL_LEN);
        self.emit_chunk(StreamOutputChunk::Progress {
            seq: self.next_seq(),
            current,
            total,
            label: clean_label,
        })
        .await
    }

    /// Emits raw binary bytes as one or more base64-encoded `StreamOutputChunk::Binary` frames
    /// (`<= STREAM_BINARY_CHUNK_MAX_BYTES = 256 KiB` decoded bytes per frame).
    pub async fn emit_binary(&self, raw: &[u8]) -> Result<(), StreamEmitError> {
        if raw.is_empty() {
            return Ok(());
        }
        for slice in raw.chunks(STREAM_BINARY_CHUNK_MAX_BYTES) {
            self.emit_chunk(StreamOutputChunk::Binary {
                seq: self.next_seq(),
                data_b64: B64.encode(slice),
            })
            .await?;
        }
        Ok(())
    }

    pub async fn emit_done(
        &self,
        exit_code: i32,
        summary_json: Option<serde_json::Value>,
    ) -> Result<(), StreamEmitError> {
        self.emit_chunk(StreamOutputChunk::Done {
            seq: self.next_seq(),
            exit_code,
            summary_json,
        })
        .await
    }

    pub async fn emit_error(
        &self,
        code: ErrorCode,
        message: impl Into<String>,
    ) -> Result<(), StreamEmitError> {
        let scrubbed = self.scrub_text(&message.into());
        let clean = truncate_utf8_bytes(&scrubbed, MAX_STREAM_MESSAGE_LEN);
        self.emit_chunk(StreamOutputChunk::Error {
            seq: self.next_seq(),
            code,
            message: clean,
        })
        .await
    }

    /// Best-effort terminal `Done` emission (logs on closed/stalled receiver).
    pub async fn finish_done(&self, exit_code: i32, summary_json: Option<serde_json::Value>) {
        if let Err(err) = self.emit_done(exit_code, summary_json).await {
            tracing::debug!(?err, exit_code, "terminal stream Done chunk not delivered");
        }
    }

    /// Best-effort terminal `Error` emission (logs on closed/stalled receiver).
    pub async fn finish_error(&self, code: ErrorCode, message: impl Into<String>) {
        if let Err(err) = self.emit_error(code, message).await {
            tracing::debug!(?err, ?code, "terminal stream Error chunk not delivered");
        }
    }
}

/// Environment baseline applied after `Command::env_clear()` for streaming commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildEnvMode {
    /// Copies allowlisted safe child variables from `config/child_env.rs` (`PATH`, `HOME`, `TERM`, `LANG`, etc.).
    SafeChild,
    /// Copies minimal systemd/CLI variables from `config/child_env.rs` (`PATH`, `LANG`, `LC_ALL` + Windows system roots).
    MinimalSystemd,
}

/// Shell-free specification for a bounded streaming subprocess.
pub struct StreamingCommandSpec {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub env_mode: ChildEnvMode,
    pub extra_env: Vec<(String, Zeroizing<String>)>,
    pub timeout: Duration,
    pub capture_tail_bytes: usize,
}

/// Terminal outcome returned by [`run_streaming_command`] / [`run_prepared_streaming_command`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamingCommandOutcome {
    pub exit_code: i32,
    pub success: bool,
    pub cancelled: bool,
    pub timed_out: bool,
    pub stalled: bool,
    pub captured_output: String,
    pub captured_truncated: bool,
}

impl StreamingCommandOutcome {
    /// Maps cancellation, consumer stall, or timeout into a canonical `AgentResponse::Error`.
    pub fn check_abort(&self, label: &str, timeout: Duration) -> Result<(), Box<AgentResponse>> {
        if self.cancelled {
            return Err(Box::new(AgentResponse::Error {
                code: ErrorCode::Conflict,
                message: format!("{label} cancelled by stream close"),
            }));
        }
        if self.stalled {
            return Err(Box::new(AgentResponse::Error {
                code: ErrorCode::UpstreamTimeout,
                message: format!("{label} aborted: stream consumer stalled"),
            }));
        }
        if self.timed_out {
            return Err(Box::new(AgentResponse::Error {
                code: ErrorCode::UpstreamTimeout,
                message: format!("{label} timed out after {}s", timeout.as_secs()),
            }));
        }
        Ok(())
    }
}

/// Error returned when a streaming subprocess cannot even be spawned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamingCommandError {
    NotFound(String),
    Spawn(String),
}

impl StreamingCommandError {
    pub fn into_error_pair(self) -> (ErrorCode, String) {
        match self {
            Self::NotFound(msg) => (ErrorCode::AgentUnreachable, msg),
            Self::Spawn(msg) => (ErrorCode::InternalError, msg),
        }
    }
}

/// Spawns a shell-free command with `.env_clear()`, `process_group(0)`, concurrent coalesced scrubbed stdout/stderr
/// streaming, stall backpressure, and cancel-safe `SIGTERM -> 3s -> SIGKILL` PGID reaping.
pub async fn run_streaming_command(
    spec: &StreamingCommandSpec,
    emitter: &StreamEmitter,
    cancel: &CancellationToken,
) -> Result<StreamingCommandOutcome, StreamingCommandError> {
    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.args).env_clear();
    if let Some(ref cwd) = spec.cwd {
        cmd.current_dir(cwd);
    }
    let base_env = match spec.env_mode {
        ChildEnvMode::SafeChild => collect_safe_child_env(),
        ChildEnvMode::MinimalSystemd => collect_minimal_systemd_env(),
    };
    for (k, v) in base_env {
        cmd.env(k, v);
    }
    for (k, v) in &spec.extra_env {
        cmd.env(k, v.as_str());
    }
    run_prepared_streaming_command(
        cmd,
        &spec.program,
        spec.timeout,
        spec.capture_tail_bytes,
        emitter,
        cancel,
    )
    .await
}

/// Runs a caller-prepared `tokio::process::Command` with guaranteed `process_group(0)`, `kill_on_drop(true)`,
/// `ChildPgidDropGuard`, bounded coalesced scrubbed stdout/stderr streaming, and cancel-safe PGID reaping.
pub async fn run_prepared_streaming_command(
    mut cmd: Command,
    program_label: &str,
    timeout: Duration,
    capture_tail_bytes: usize,
    emitter: &StreamEmitter,
    cancel: &CancellationToken,
) -> Result<StreamingCommandOutcome, StreamingCommandError> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    {
        cmd.process_group(0);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err(StreamingCommandError::NotFound(format!(
                "RUNTIME_UNAVAILABLE: '{program_label}' binary is not installed"
            )));
        }
        Err(err) => {
            return Err(StreamingCommandError::Spawn(InStreamRedactor::redact_str(
                &format!("failed to spawn '{program_label}': {err}"),
            )));
        }
    };

    let pgid = child_pgid(&child);
    let mut pgid_guard = ChildPgidDropGuard::new(pgid);
    let stall_cancel = CancellationToken::new();
    let capture = Arc::new(Mutex::new(BoundedCapture::new(capture_tail_bytes)));

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let mut stdout_task = tokio::spawn(stream_pipe_task(
        stdout_pipe,
        StreamFd::Stdout,
        emitter.clone(),
        stall_cancel.clone(),
        Arc::clone(&capture),
    ));
    let mut stderr_task = tokio::spawn(stream_pipe_task(
        stderr_pipe,
        StreamFd::Stderr,
        emitter.clone(),
        stall_cancel.clone(),
        Arc::clone(&capture),
    ));

    let deadline = tokio::time::sleep(timeout);
    tokio::pin!(deadline);

    let (exit_code, success, cancelled, timed_out, stalled) = tokio::select! {
        biased;
        () = cancel.cancelled() => {
            reap_child_process_group(&mut child, pgid).await;
            pgid_guard.disarm();
            (-1, false, true, false, false)
        }
        () = stall_cancel.cancelled() => {
            reap_child_process_group(&mut child, pgid).await;
            pgid_guard.disarm();
            (-1, false, false, false, true)
        }
        () = &mut deadline => {
            reap_child_process_group(&mut child, pgid).await;
            pgid_guard.disarm();
            (-1, false, false, true, false)
        }
        wait_res = child.wait() => {
            // Reap any surviving background grandchildren still in `-pgid` even after exit 0.
            reap_surviving_process_group(pgid, DEFAULT_PROCESS_GROUP_KILL_GRACE).await;
            pgid_guard.disarm();
            match wait_res {
                Ok(status) => (status.code().unwrap_or(-1), status.success(), false, false, false),
                Err(err) => {
                    stdout_task.abort();
                    stderr_task.abort();
                    return Err(StreamingCommandError::Spawn(InStreamRedactor::redact_str(
                        &format!("waiting for '{program_label}' failed: {err}"),
                    )));
                }
            }
        }
    };

    let drain_budget = if cancelled || timed_out || stalled {
        STREAM_PIPE_DRAIN_KILLED
    } else {
        STREAM_PIPE_DRAIN_NORMAL
    };
    let out_stalled = await_stream_pipe(&mut stdout_task, drain_budget).await;
    let err_stalled = await_stream_pipe(&mut stderr_task, drain_budget).await;
    let final_stalled = stalled || out_stalled || err_stalled;

    let (captured_output, captured_truncated) = {
        let mut guard = capture
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.take()
    };

    Ok(StreamingCommandOutcome {
        exit_code,
        success: success && !final_stalled,
        cancelled,
        timed_out,
        stalled: final_stalled,
        captured_output,
        captured_truncated,
    })
}

async fn await_stream_pipe(
    task: &mut tokio::task::JoinHandle<bool>,
    drain_budget: Duration,
) -> bool {
    match tokio::time::timeout(drain_budget, &mut *task).await {
        Ok(Ok(stalled)) => stalled,
        Ok(Err(_)) => false,
        Err(_) => {
            task.abort();
            false
        }
    }
}

/// Reads up to `cap` bytes from an async pipe, draining any remainder in fixed 8 KiB scratch chunks so
/// the child never receives `SIGPIPE`, and returns `(bytes, truncated)`.
pub(crate) async fn read_capped_pipe_bytes<R: AsyncRead + Unpin>(
    pipe: Option<R>,
    cap: usize,
) -> (Vec<u8>, bool) {
    let Some(mut reader) = pipe else {
        return (Vec::new(), false);
    };
    let mut buf = Vec::with_capacity(4096);
    {
        let mut limited = (&mut reader).take(cap as u64 + 1);
        if let Err(err) = limited.read_to_end(&mut buf).await {
            tracing::debug!(error = %err, "subprocess capped pipe read failed");
        }
    }
    let truncated = buf.len() > cap;
    if truncated {
        buf.truncate(cap);
        let mut discard = [0u8; PIPE_READ_SCRATCH_BYTES];
        while matches!(reader.read(&mut discard).await, Ok(n) if n > 0) {}
    }
    (buf, truncated)
}

/// Awaits a background pipe reader task within `grace`, aborting it on timeout so leaked-FD
/// grandchildren can NEVER deadlock callers holding concurrency semaphores.
pub(crate) async fn drain_pipe_task_bounded<T: Default>(
    mut task: tokio::task::JoinHandle<T>,
    grace: Duration,
) -> T {
    match tokio::time::timeout(grace, &mut task).await {
        Ok(Ok(val)) => val,
        Ok(Err(_)) => T::default(),
        Err(_) => {
            task.abort();
            T::default()
        }
    }
}

/// Acquires `(per_resource_mutex, global_semaphore)` in strict deadlock-free order while remaining
/// cancel-safe when `cancel` is provided.
pub(crate) async fn acquire_lock_and_permit_cancel_safe(
    lock: Arc<tokio::sync::Mutex<()>>,
    sem: &Arc<tokio::sync::Semaphore>,
    cancel: Option<&CancellationToken>,
    label: &str,
) -> Result<
    (
        tokio::sync::OwnedMutexGuard<()>,
        tokio::sync::OwnedSemaphorePermit,
    ),
    (ErrorCode, String),
> {
    let guard = match cancel {
        Some(tok) => tokio::select! {
            biased;
            () = tok.cancelled() => {
                return Err((ErrorCode::Conflict, format!("{label} cancelled while waiting for lock")));
            }
            g = lock.lock_owned() => g,
        },
        None => lock.lock_owned().await,
    };
    let permit = match cancel {
        Some(tok) => tokio::select! {
            biased;
            () = tok.cancelled() => {
                return Err((ErrorCode::Conflict, format!("{label} cancelled while waiting for concurrency slot")));
            }
            res = Arc::clone(sem).acquire_owned() => res.map_err(|_| {
                (ErrorCode::InternalError, format!("{label} concurrency semaphore closed"))
            })?,
        },
        None => Arc::clone(sem).acquire_owned().await.map_err(|_| {
            (
                ErrorCode::InternalError,
                format!("{label} concurrency semaphore closed"),
            )
        })?,
    };
    if cancel.is_some_and(CancellationToken::is_cancelled) {
        return Err((
            ErrorCode::Conflict,
            format!("{label} cancelled before execution"),
        ));
    }
    Ok((guard, permit))
}

struct BoundedCapture {
    max_bytes: usize,
    buf: String,
    truncated: bool,
}

impl BoundedCapture {
    fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            buf: String::new(),
            truncated: false,
        }
    }

    fn push(&mut self, chunk: &str) {
        if self.max_bytes == 0 || chunk.is_empty() {
            return;
        }
        let rem = self.max_bytes.saturating_sub(self.buf.len());
        if rem == 0 {
            self.truncated = true;
            return;
        }
        if chunk.len() <= rem {
            self.buf.push_str(chunk);
        } else {
            let mut end = rem;
            while end > 0 && !chunk.is_char_boundary(end) {
                end -= 1;
            }
            self.buf.push_str(&chunk[..end]);
            self.truncated = true;
        }
    }

    fn take(&mut self) -> (String, bool) {
        (std::mem::take(&mut self.buf), self.truncated)
    }
}

async fn stream_pipe_task<R: AsyncRead + Unpin>(
    pipe: Option<R>,
    fd: StreamFd,
    emitter: StreamEmitter,
    stall_cancel: CancellationToken,
    capture: Arc<Mutex<BoundedCapture>>,
) -> bool {
    let Some(mut reader) = pipe else {
        return false;
    };

    let mut redactor = InStreamRedactor::new();
    let mut read_buf = [0u8; PIPE_READ_SCRATCH_BYTES];
    let mut pending_bytes: Vec<u8> = Vec::with_capacity(STREAM_COALESCE_FLUSH_BYTES);
    let mut flush_timer = tokio::time::interval(STREAM_COALESCE_INTERVAL);
    flush_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Consume the immediate first tick so timer fires 100ms after first buffered data.
    flush_timer.tick().await;

    loop {
        tokio::select! {
            biased;
            () = stall_cancel.cancelled() => {
                return true;
            }
            read_res = reader.read(&mut read_buf) => {
                match read_res {
                    Ok(0) => {
                        let tail = redactor.finish();
                        pending_bytes.extend_from_slice(&tail);
                        if !pending_bytes.is_empty()
                            && flush_pending_bytes(&mut pending_bytes, true, fd, &emitter, &capture).await.is_err()
                        {
                            stall_cancel.cancel();
                            return true;
                        }
                        return false;
                    }
                    Ok(n) => {
                        let redacted = redactor.redact_chunk(&read_buf[..n]);
                        pending_bytes.extend_from_slice(&redacted);
                        let flush_threshold =
                            STREAM_COALESCE_FLUSH_BYTES.max(emitter.max_secret_literal_len() + 64);
                        if pending_bytes.len() >= flush_threshold
                            && flush_pending_bytes(&mut pending_bytes, false, fd, &emitter, &capture).await.is_err()
                        {
                            stall_cancel.cancel();
                            return true;
                        }
                    }
                    Err(err) => {
                        tracing::debug!(error = %err, "streaming subprocess pipe read failed");
                        let tail = redactor.finish();
                        pending_bytes.extend_from_slice(&tail);
                        if !pending_bytes.is_empty()
                            && flush_pending_bytes(&mut pending_bytes, true, fd, &emitter, &capture).await.is_err()
                        {
                            stall_cancel.cancel();
                            return true;
                        }
                        return false;
                    }
                }
            }
            _ = flush_timer.tick(), if !pending_bytes.is_empty() => {
                if flush_pending_bytes(&mut pending_bytes, false, fd, &emitter, &capture).await.is_err() {
                    stall_cancel.cancel();
                    return true;
                }
            }
        }
    }
}

/// Flushes UTF-8-complete bytes from `pending` through literal scrubbing and bounded `StreamEmitter::emit_scrubbed_log`.
/// When `!eof`, retains both any incomplete trailing UTF-8 sequence (up to 3 bytes) AND a UTF-8-safe overlap holdback
/// tail of `max_literal_len.saturating_sub(1)` bytes so literal secrets split across `16 KiB` or `100ms` flush
/// boundaries can NEVER leak unredacted.
async fn flush_pending_bytes(
    pending: &mut Vec<u8>,
    eof: bool,
    fd: StreamFd,
    emitter: &StreamEmitter,
    capture: &Arc<Mutex<BoundedCapture>>,
) -> Result<(), StreamEmitError> {
    if pending.is_empty() {
        return Ok(());
    }
    let (text, trailing_utf8) = if eof {
        let bytes = std::mem::take(pending);
        (String::from_utf8_lossy(&bytes).into_owned(), Vec::new())
    } else {
        match std::str::from_utf8(pending) {
            Ok(s) => {
                let owned = s.to_owned();
                pending.clear();
                (owned, Vec::new())
            }
            Err(err) => {
                let valid = err.valid_up_to();
                if err.error_len().is_none() {
                    if valid == 0 {
                        return Ok(());
                    }
                    let owned = String::from_utf8_lossy(&pending[..valid]).into_owned();
                    let trailing = pending[valid..].to_vec();
                    pending.clear();
                    (owned, trailing)
                } else {
                    let bytes = std::mem::take(pending);
                    (String::from_utf8_lossy(&bytes).into_owned(), Vec::new())
                }
            }
        }
    };

    if text.is_empty() {
        pending.extend_from_slice(&trailing_utf8);
        return Ok(());
    }

    let mut scrubbed = text.replace('\0', "");
    emitter.scrub_literals_in_place(&mut scrubbed);

    let emit_str = if !eof {
        let holdback = emitter.max_secret_literal_len().saturating_sub(1);
        if holdback > 0 {
            if scrubbed.len() <= holdback {
                pending.extend_from_slice(scrubbed.as_bytes());
                pending.extend_from_slice(&trailing_utf8);
                return Ok(());
            }
            let mut cut = scrubbed.len() - holdback;
            while cut > 0 && !scrubbed.is_char_boundary(cut) {
                cut -= 1;
            }
            if cut == 0 {
                pending.extend_from_slice(scrubbed.as_bytes());
                pending.extend_from_slice(&trailing_utf8);
                return Ok(());
            }
            pending.extend_from_slice(&scrubbed.as_bytes()[cut..]);
            pending.extend_from_slice(&trailing_utf8);
            scrubbed.truncate(cut);
            scrubbed
        } else {
            pending.extend_from_slice(&trailing_utf8);
            scrubbed
        }
    } else {
        scrubbed
    };

    if emit_str.is_empty() {
        return Ok(());
    }
    {
        let mut cap = capture
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        cap.push(&emit_str);
    }
    emitter.emit_scrubbed_log(fd, &emit_str).await
}

fn sanitize_bounded_single_line(raw: &str, max_bytes: usize) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    truncate_utf8_bytes(cleaned.trim(), max_bytes)
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use common::STREAM_OUTPUT_CHANNEL_CAP;

    #[test]
    fn parse_proc_stat_handles_spaces_and_parens_in_comm() {
        let line = "4210 (my (proc) name) S 1000 4210 1000 0 -1 0 0";
        assert_eq!(parse_proc_stat_ppid_and_pgid(line), Some((1000, 4210)));
    }

    #[tokio::test]
    async fn streaming_command_scrubs_secrets_and_emits_log_chunks() {
        let (tx, mut rx) = mpsc::channel(STREAM_OUTPUT_CHANNEL_CAP);
        let secret = concat!("ghp_", "99887766554433221100AABBCCDDeeffGGHH");
        let literal_secret = concat!("CustomDeployTok_", "9182736455");
        let emitter = StreamEmitter::new(tx, Duration::from_secs(5))
            .with_secret_literals(vec![literal_secret.to_owned()]);
        let cancel = CancellationToken::new();

        #[cfg(windows)]
        let (prog, args) = (
            "cmd.exe".to_owned(),
            vec![
                "/C".to_owned(),
                format!("echo token={secret} custom={literal_secret} ok_marker"),
            ],
        );
        #[cfg(unix)]
        let (prog, args) = (
            "/bin/sh".to_owned(),
            vec![
                "-c".to_owned(),
                format!("printf 'token={secret} custom={literal_secret} ok_marker\\n'"),
            ],
        );

        let spec = StreamingCommandSpec {
            program: prog,
            args,
            cwd: None,
            env_mode: ChildEnvMode::SafeChild,
            extra_env: Vec::new(),
            timeout: Duration::from_secs(10),
            capture_tail_bytes: 4096,
        };
        let out = run_streaming_command(&spec, &emitter, &cancel)
            .await
            .expect("spawn streaming echo");
        assert!(out.success, "expected exit 0, got {}", out.exit_code);
        assert!(!out.captured_output.contains(secret));
        assert!(!out.captured_output.contains(literal_secret));
        assert!(out.captured_output.contains("ok_marker"));
        assert!(out.captured_output.contains("[REDACTED]"));

        drop(emitter);
        let mut combined = String::new();
        while let Some(chunk) = rx.recv().await {
            if let StreamOutputChunk::Log { data, .. } = chunk {
                combined.push_str(&data);
            }
        }
        assert!(combined.contains("ok_marker"));
        assert!(!combined.contains(secret));
        assert!(!combined.contains(literal_secret));
    }

    #[tokio::test]
    async fn streaming_command_aborts_cleanly_on_stall_timeout() {
        // Channel cap 1 + never draining triggers stall timeout quickly.
        let (tx, _rx) = mpsc::channel(1);
        let emitter = StreamEmitter::new(tx, Duration::from_millis(150));
        let cancel = CancellationToken::new();

        // Fill channel first so next emit blocks until stall_timeout.
        emitter
            .emit_phase("prefill", "occupying cap=1 slot")
            .await
            .expect("prefill succeeds");

        #[cfg(windows)]
        let (prog, args) = (
            "cmd.exe".to_owned(),
            vec![
                "/C".to_owned(),
                "for /L %i in (1,1,500) do @echo streaming_line_%i_padding_data".to_owned(),
            ],
        );
        #[cfg(unix)]
        let (prog, args) = (
            "/bin/sh".to_owned(),
            vec![
                "-c".to_owned(),
                "i=0; while [ $i -lt 500 ]; do echo streaming_line_$i_padding_data; i=$((i+1)); done"
                    .to_owned(),
            ],
        );

        let spec = StreamingCommandSpec {
            program: prog,
            args,
            cwd: None,
            env_mode: ChildEnvMode::SafeChild,
            extra_env: Vec::new(),
            timeout: Duration::from_secs(10),
            capture_tail_bytes: 1024,
        };
        let out = run_streaming_command(&spec, &emitter, &cancel)
            .await
            .expect("spawn stalled cmd");
        assert!(out.stalled, "expected stalled=true, got {out:?}");
        assert!(!out.success);
    }

    #[tokio::test]
    async fn streaming_command_cancels_and_reaps_cleanly() {
        let (tx, mut rx) = mpsc::channel(STREAM_OUTPUT_CHANNEL_CAP);
        let emitter = StreamEmitter::new(tx, Duration::from_secs(5));
        let cancel = CancellationToken::new();
        let cancel_trigger = cancel.clone();

        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            cancel_trigger.cancel();
        });

        #[cfg(windows)]
        let (prog, args) = (
            "cmd.exe".to_owned(),
            vec![
                "/C".to_owned(),
                "echo started && ping -n 20 127.0.0.1 >nul".to_owned(),
            ],
        );
        #[cfg(unix)]
        let (prog, args) = (
            "/bin/sh".to_owned(),
            vec!["-c".to_owned(), "echo started; sleep 20".to_owned()],
        );

        let spec = StreamingCommandSpec {
            program: prog,
            args,
            cwd: None,
            env_mode: ChildEnvMode::SafeChild,
            extra_env: Vec::new(),
            timeout: Duration::from_secs(15),
            capture_tail_bytes: 1024,
        };
        let started = Instant::now();
        let out = run_streaming_command(&spec, &emitter, &cancel)
            .await
            .expect("spawn cancellable cmd");
        assert!(out.cancelled, "expected cancelled=true, got {out:?}");
        assert!(
            started.elapsed() < Duration::from_secs(6),
            "cancellation took too long: {:?}",
            started.elapsed()
        );
        drop(emitter);
        while rx.recv().await.is_some() {}
    }

    #[tokio::test]
    async fn p1_1_split_boundary_literal_secret_and_chained_with_secret_literals_never_leak() {
        let (tx, mut rx) = mpsc::channel(STREAM_OUTPUT_CHANNEL_CAP);
        let secret_a = format!("{}_{}", concat!("AlphaLit", "Tok"), "1122334455");
        let secret_b = format!("{}_{}", concat!("BetaLit", "Tok"), "6677889900");
        // Chained calls MUST preserve secret_a while adding secret_b!
        let emitter = StreamEmitter::new(tx, Duration::from_secs(5))
            .with_secret_literals(vec![secret_a.clone()])
            .with_secret_literals(vec![secret_b.clone()]);
        assert_eq!(
            emitter.scrub_text(&format!("a={secret_a} b={secret_b}")),
            "a=[REDACTED] b=[REDACTED]"
        );

        // Drive stream_pipe_task directly with a duplex stream splitting secret_a across 16 KiB and secret_b across 100ms!
        let (mut writer, reader) = tokio::io::duplex(64 * 1024);
        let capture = Arc::new(Mutex::new(BoundedCapture::new(64 * 1024)));
        let stall_cancel = CancellationToken::new();
        let pipe_handle = tokio::spawn(stream_pipe_task(
            Some(reader),
            StreamFd::Stdout,
            emitter.clone(),
            stall_cancel,
            Arc::clone(&capture),
        ));

        use tokio::io::AsyncWriteExt;
        // Split secret_a right across the 16_384-byte coalesce boundary:
        let split_a = secret_a.len() / 2;
        let pad_len = STREAM_COALESCE_FLUSH_BYTES - split_a;
        let mut chunk1 = vec![b'x'; pad_len];
        chunk1.extend_from_slice(&secret_a.as_bytes()[..split_a]);
        writer.write_all(&chunk1).await.unwrap();
        writer.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(140)).await;
        // Finish secret_a and start first half of secret_b before another >100ms pause:
        let split_b = secret_b.len() / 2;
        let mut chunk2 = Vec::new();
        chunk2.extend_from_slice(&secret_a.as_bytes()[split_a..]);
        chunk2.extend_from_slice(b" mid ");
        chunk2.extend_from_slice(&secret_b.as_bytes()[..split_b]);
        writer.write_all(&chunk2).await.unwrap();
        writer.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(140)).await;
        // Finish secret_b + EOF:
        writer
            .write_all(&secret_b.as_bytes()[split_b..])
            .await
            .unwrap();
        writer.write_all(b" tail_ok\n").await.unwrap();
        drop(writer);

        let stalled = pipe_handle.await.unwrap();
        assert!(!stalled);
        drop(emitter);

        let mut combined = String::new();
        while let Some(chunk) = rx.recv().await {
            chunk.validate().unwrap();
            if let StreamOutputChunk::Log { data, .. } = chunk {
                combined.push_str(&data);
            }
        }
        assert!(combined.contains("mid"));
        assert!(combined.contains("tail_ok"));
        assert!(
            !combined.contains(&secret_a) && !combined.contains(&secret_a[..split_a]),
            "split secret_a leaked across 16 KiB boundary"
        );
        assert!(
            !combined.contains(&secret_b) && !combined.contains(&secret_b[..split_b]),
            "split secret_b leaked across 100ms flush boundary"
        );
    }

    #[tokio::test]
    async fn p1_7_stream_emitter_sanitizes_and_caps_metadata_so_validate_always_passes() {
        let (tx, mut rx) = mpsc::channel(STREAM_OUTPUT_CHANNEL_CAP);
        let emitter = StreamEmitter::new(tx, Duration::from_secs(5));
        emitter
            .emit_phase("  \r\n\t  ", "m".repeat(MAX_STREAM_MESSAGE_LEN + 500))
            .await
            .unwrap();
        emitter
            .emit_progress(
                1,
                Some(2),
                format!("pull\n\r\t{}", "z".repeat(MAX_STREAM_LABEL_LEN + 100)),
            )
            .await
            .unwrap();
        emitter
            .emit_error(
                ErrorCode::InternalError,
                format!("err\0{}", "e".repeat(MAX_STREAM_MESSAGE_LEN + 500)),
            )
            .await
            .unwrap();
        drop(emitter);

        let mut count = 0usize;
        while let Some(chunk) = rx.recv().await {
            chunk
                .validate()
                .expect("sanitized chunk must always pass StreamOutputChunk::validate");
            count += 1;
        }
        assert_eq!(count, 3);
    }

    #[test]
    fn p1_4_discover_descendant_pgids_never_returns_pid_or_pgid_one() {
        let dir = std::env::temp_dir().join(format!(
            "k8sagent-pgid-p1-4-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(dir.join("1/task/1")).unwrap();
        std::fs::create_dir_all(dir.join("200/task/200")).unwrap();
        std::fs::create_dir_all(dir.join("201")).unwrap();
        std::fs::write(dir.join("1/stat"), "1 (init) S 0 1 1 0 0").unwrap();
        std::fs::write(dir.join("200/stat"), "200 (sh) S 10 200 200 0 0").unwrap();
        std::fs::write(dir.join("200/task/200/children"), "201").unwrap();
        std::fs::write(dir.join("201/stat"), "201 (child) S 200 1 1 0 0").unwrap();

        assert!(discover_descendant_pgids_in_proc_root(&dir, 1, None).is_empty());
        assert!(discover_descendant_pgids_in_proc_root(&dir, 0, None).is_empty());
        assert!(
            discover_descendant_pgids_in_proc_root(&dir, 200, None).is_empty(),
            "descendant in pgrp=1 must never be returned"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
