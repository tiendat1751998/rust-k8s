//! Stage 5 M1 Multi-Host Script Runner: fail-closed opt-in, `.env_clear()`, streaming `InStreamRedactor`, and process-group reap.

use std::collections::HashMap;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{
    AgentResponse, ErrorCode, HostScriptOutcome, InStreamRedactor, MAX_SCRIPT_STREAM_BYTES,
    MAX_TUNNEL_FRAME_BYTES, RunHostScriptRequest, ScriptShellKind, ScriptTargetStatus,
};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::{Child, Command};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::config::{
    AgentConfig, SAFE_SCRIPT_HOME_UNIX, SAFE_SCRIPT_LANG, SAFE_SCRIPT_PATH_UNIX, SCRIPT_KILL_GRACE,
    SCRIPT_PGID_POLL_INTERVAL, SCRIPT_PIPE_DRAIN_GRACE, ScriptRunnerAgentConfig,
};
use crate::host_files::HostFileJail;
use crate::process_guard::{StreamEmitter, run_prepared_streaming_command};

const PIPE_READ_CHUNK_BYTES: usize = 8 * 1024;
const OUTCOME_FRAME_RESERVE_BYTES: usize = 2048;

struct ActiveRunGuard {
    run_id: Uuid,
    active: Arc<Mutex<HashMap<Uuid, CancellationToken>>>,
}

impl Drop for ActiveRunGuard {
    fn drop(&mut self) {
        let mut guard = self
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.remove(&self.run_id);
    }
}

struct CapturedStream {
    text: String,
    truncated: bool,
}

/// Executes bounded scripts under a concurrency semaphore with fail-closed env scrubbing and process-group cleanup.
#[derive(Clone)]
pub struct ScriptRunner {
    cfg: ScriptRunnerAgentConfig,
    jail: HostFileJail,
    sem: Arc<Semaphore>,
    active: Arc<Mutex<HashMap<Uuid, CancellationToken>>>,
}

impl ScriptRunner {
    pub fn from_agent_config(config: &AgentConfig, jail: HostFileJail) -> Self {
        let max_conc = config.script_runner.max_concurrent.max(1);
        Self {
            cfg: config.script_runner.clone(),
            jail,
            sem: Arc::new(Semaphore::new(max_conc)),
            active: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.cfg.enabled
    }

    /// Signals a specific active script run to terminate cleanly (`SIGTERM -> 3s -> SIGKILL`).
    pub fn cancel_run(&self, run_id: Uuid) -> AgentResponse {
        let token = {
            let guard = self
                .active
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.get(&run_id).cloned()
        };
        let active = if let Some(tok) = token {
            tok.cancel();
            true
        } else {
            false
        };
        AgentResponse::CommandOk {
            message: Some(if active {
                "script cancellation requested".to_owned()
            } else {
                "script run is not active".to_owned()
            }),
            detail: Some(serde_json::json!({
                "run_id": run_id,
                "active": active,
            })),
        }
    }

    /// Cancels every active script run (invoked on tunnel drop or shutdown).
    pub fn cancel_all(&self) {
        let tokens: Vec<CancellationToken> = {
            let guard = self
                .active
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.values().cloned().collect()
        };
        for tok in tokens {
            tok.cancel();
        }
    }

    /// Executes [`RunHostScriptRequest`] if opted in, capturing redacted stdout/stderr and guaranteeing zero zombies.
    pub async fn run_script(
        &self,
        req: RunHostScriptRequest,
        session_cancel: &CancellationToken,
    ) -> AgentResponse {
        self.run_script_with_lease(req, session_cancel, false).await
    }

    /// Executes [`RunHostScriptRequest`] honoring an optional signed `ScriptRunner` capability lease.
    pub async fn run_script_with_lease(
        &self,
        req: RunHostScriptRequest,
        session_cancel: &CancellationToken,
        lease_granted: bool,
    ) -> AgentResponse {
        if !self.cfg.enabled && !lease_granted {
            return AgentResponse::Error {
                code: ErrorCode::Forbidden,
                message: "script runner requires a signed ScriptRunner lease or AGENT_ENABLE_SCRIPT_RUNNER=true"
                    .to_owned(),
            };
        }

        let validated_cwd = if let Some(ref raw_wd) = req.working_dir {
            let jail = self.jail.clone();
            let wd_owned = raw_wd.clone();
            match tokio::task::spawn_blocking(move || jail.validate_working_dir(&wd_owned)).await {
                Ok(Ok(path)) => Some(path),
                Ok(Err(err)) => {
                    return AgentResponse::Error {
                        code: err.error_code(),
                        message: err.to_string(),
                    };
                }
                Err(join_err) => {
                    return AgentResponse::Error {
                        code: ErrorCode::InternalError,
                        message: format!("working_dir validation failed: {join_err}"),
                    };
                }
            }
        } else {
            None
        };

        let run_cancel = session_cancel.child_token();
        {
            let mut guard = self
                .active
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.contains_key(&req.run_id) {
                return AgentResponse::Error {
                    code: ErrorCode::Conflict,
                    message: format!("script run `{}` is already executing", req.run_id),
                };
            }
            guard.insert(req.run_id, run_cancel.clone());
        }
        let _active_guard = ActiveRunGuard {
            run_id: req.run_id,
            active: Arc::clone(&self.active),
        };

        let started_at = Instant::now();
        let timeout_dur = Duration::from_secs(u64::from(req.timeout_secs));
        let deadline = tokio::time::sleep(timeout_dur);
        tokio::pin!(deadline);

        let _permit = tokio::select! {
            biased;
            () = run_cancel.cancelled() => {
                return AgentResponse::HostScriptResult(build_cancelled_outcome(req.run_id, started_at));
            }
            () = &mut deadline => {
                return AgentResponse::HostScriptResult(build_timeout_outcome(req.run_id, started_at));
            }
            acquired = Arc::clone(&self.sem).acquire_owned() => match acquired {
                Ok(p) => p,
                Err(_) => {
                    return AgentResponse::Error {
                        code: ErrorCode::InternalError,
                        message: "script runner concurrency semaphore closed".to_owned(),
                    };
                }
            }
        };

        let mut cmd =
            build_shell_command(&self.cfg, req.shell, &req.script, validated_cwd.as_deref());
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return AgentResponse::Error {
                    code: ErrorCode::AgentUnreachable,
                    message: format!("RUNTIME_UNAVAILABLE: shell `{}` not found", req.shell),
                };
            }
            Err(err) => {
                return AgentResponse::Error {
                    code: ErrorCode::InternalError,
                    message: format!("failed to spawn script shell: {err}"),
                };
            }
        };

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let mut stdout_task = tokio::spawn(drain_redacted_pipe(stdout_pipe));
        let mut stderr_task = tokio::spawn(drain_redacted_pipe(stderr_pipe));

        let (exit_code, timed_out, cancelled) = tokio::select! {
            biased;
            () = run_cancel.cancelled() => {
                terminate_child_and_reap(&mut child).await;
                (None, false, true)
            }
            () = &mut deadline => {
                terminate_child_and_reap(&mut child).await;
                (None, true, false)
            }
            wait_res = child.wait() => {
                let code = wait_res.ok().and_then(|s| s.code());
                (code, false, false)
            }
        };

        let stdout_cap = await_pipe_task(&mut stdout_task).await;
        let stderr_cap = await_pipe_task(&mut stderr_task).await;

        let status = if cancelled {
            ScriptTargetStatus::Cancelled
        } else if timed_out {
            ScriptTargetStatus::TimedOut
        } else if exit_code == Some(0) {
            ScriptTargetStatus::Succeeded
        } else {
            ScriptTargetStatus::Failed
        };

        let duration_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        let mut outcome = HostScriptOutcome {
            run_id: req.run_id,
            status,
            exit_code,
            stdout: stdout_cap.text,
            stderr: stderr_cap.text,
            stdout_truncated: stdout_cap.truncated,
            stderr_truncated: stderr_cap.truncated,
            duration_ms,
            timed_out,
            cancelled,
        };
        enforce_frame_size_bound(&mut outcome);
        AgentResponse::HostScriptResult(outcome)
    }

    /// Streaming variant of [`run_script`]: emits live scrubbed `StreamOutputChunk::Log` frames and reaps `-pgid` on cancel/stall/timeout.
    pub async fn run_script_stream(
        &self,
        req: RunHostScriptRequest,
        emitter: &StreamEmitter,
        cancel: &CancellationToken,
    ) {
        self.run_script_stream_with_lease(req, emitter, cancel, false)
            .await;
    }

    /// Streaming variant of [`run_script_with_lease`] honoring an optional signed `ScriptRunner` lease.
    pub async fn run_script_stream_with_lease(
        &self,
        req: RunHostScriptRequest,
        emitter: &StreamEmitter,
        cancel: &CancellationToken,
        lease_granted: bool,
    ) {
        if !self.cfg.enabled && !lease_granted {
            emitter
                .finish_error(
                    ErrorCode::Forbidden,
                    "script runner requires a signed ScriptRunner lease or AGENT_ENABLE_SCRIPT_RUNNER=true",
                )
                .await;
            return;
        }
        if let Err(err) = req.validate() {
            emitter
                .finish_error(err.error_code(), err.to_string())
                .await;
            return;
        }

        let validated_cwd = if let Some(ref raw_wd) = req.working_dir {
            let jail = self.jail.clone();
            let wd_owned = raw_wd.clone();
            match tokio::task::spawn_blocking(move || jail.validate_working_dir(&wd_owned)).await {
                Ok(Ok(path)) => Some(path),
                Ok(Err(err)) => {
                    emitter
                        .finish_error(err.error_code(), err.to_string())
                        .await;
                    return;
                }
                Err(join_err) => {
                    emitter
                        .finish_error(
                            ErrorCode::InternalError,
                            format!("working_dir validation failed: {join_err}"),
                        )
                        .await;
                    return;
                }
            }
        } else {
            None
        };

        let run_cancel = cancel.child_token();
        let already_active = {
            let mut guard = self
                .active
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let std::collections::hash_map::Entry::Vacant(e) = guard.entry(req.run_id) {
                e.insert(run_cancel.clone());
                false
            } else {
                true
            }
        };
        if already_active {
            emitter
                .finish_error(
                    ErrorCode::Conflict,
                    format!("script run `{}` is already executing", req.run_id),
                )
                .await;
            return;
        }
        let _active_guard = ActiveRunGuard {
            run_id: req.run_id,
            active: Arc::clone(&self.active),
        };

        let started_at = Instant::now();
        let timeout_dur = Duration::from_secs(u64::from(req.timeout_secs));
        let deadline = tokio::time::sleep(timeout_dur);
        tokio::pin!(deadline);

        let _permit = tokio::select! {
            biased;
            () = run_cancel.cancelled() => {
                let outcome = build_cancelled_outcome(req.run_id, started_at);
                emitter.finish_done(-1, serde_json::to_value(&outcome).ok()).await;
                return;
            }
            () = &mut deadline => {
                let outcome = build_timeout_outcome(req.run_id, started_at);
                emitter.finish_done(-1, serde_json::to_value(&outcome).ok()).await;
                return;
            }
            acquired = Arc::clone(&self.sem).acquire_owned() => match acquired {
                Ok(p) => p,
                Err(_) => {
                    emitter
                        .finish_error(
                            ErrorCode::InternalError,
                            "script runner concurrency semaphore closed",
                        )
                        .await;
                    return;
                }
            }
        };

        let remaining = timeout_dur.saturating_sub(started_at.elapsed());
        if remaining.is_zero() {
            let outcome = build_timeout_outcome(req.run_id, started_at);
            emitter
                .finish_done(-1, serde_json::to_value(&outcome).ok())
                .await;
            return;
        }

        if emitter
            .emit_phase("exec", format!("Executing {} script", req.shell))
            .await
            .is_err()
        {
            return;
        }

        let cmd = build_shell_command(&self.cfg, req.shell, &req.script, validated_cwd.as_deref());
        let label = req.shell.to_string();
        let run_out = match run_prepared_streaming_command(
            cmd,
            &label,
            remaining,
            MAX_SCRIPT_STREAM_BYTES,
            emitter,
            &run_cancel,
        )
        .await
        {
            Ok(out) => out,
            Err(err) => {
                let (code, msg) = err.into_error_pair();
                emitter.finish_error(code, msg).await;
                return;
            }
        };

        if run_out.stalled {
            return;
        }
        let status = if run_out.cancelled {
            ScriptTargetStatus::Cancelled
        } else if run_out.timed_out {
            ScriptTargetStatus::TimedOut
        } else if run_out.success {
            ScriptTargetStatus::Succeeded
        } else {
            ScriptTargetStatus::Failed
        };
        let duration_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        let mut outcome = HostScriptOutcome {
            run_id: req.run_id,
            status,
            exit_code: (!run_out.cancelled && !run_out.timed_out).then_some(run_out.exit_code),
            stdout: run_out.captured_output,
            stderr: String::new(),
            stdout_truncated: run_out.captured_truncated,
            stderr_truncated: false,
            duration_ms,
            timed_out: run_out.timed_out,
            cancelled: run_out.cancelled,
        };
        enforce_frame_size_bound(&mut outcome);
        emitter
            .finish_done(run_out.exit_code, serde_json::to_value(&outcome).ok())
            .await;
    }
}

fn build_shell_command(
    cfg: &ScriptRunnerAgentConfig,
    shell: ScriptShellKind,
    script: &str,
    working_dir: Option<&std::path::Path>,
) -> Command {
    #[cfg(unix)]
    let mut cmd = {
        let _ = cfg;
        let mut c = Command::new(shell.unix_binary_path());
        c.arg("-c").arg(script);
        c.process_group(0);
        c.env_clear();
        c.env("PATH", SAFE_SCRIPT_PATH_UNIX);
        c.env("HOME", SAFE_SCRIPT_HOME_UNIX);
        c.env("LANG", SAFE_SCRIPT_LANG);
        if let Some(dir) = working_dir {
            c.current_dir(dir);
        } else if std::path::Path::new(SAFE_SCRIPT_HOME_UNIX).is_dir() {
            c.current_dir(SAFE_SCRIPT_HOME_UNIX);
        }
        c
    };

    #[cfg(windows)]
    let mut cmd = {
        let _ = shell;
        let _ = (
            SAFE_SCRIPT_PATH_UNIX,
            SAFE_SCRIPT_HOME_UNIX,
            SAFE_SCRIPT_LANG,
        );
        let sys_root = &cfg.windows_system_root;
        let cmd_exe = sys_root.join("System32").join("cmd.exe");
        let safe_path = format!(
            "{};{}",
            sys_root.join("System32").display(),
            sys_root.display()
        );
        let temp_dir = std::env::temp_dir();
        let mut c = Command::new(cmd_exe);
        c.arg("/C").arg(script);
        c.env_clear();
        c.env("SYSTEMROOT", sys_root);
        c.env("PATH", safe_path);
        c.env("TEMP", &temp_dir);
        c.env("TMP", &temp_dir);
        if let Some(dir) = working_dir {
            c.current_dir(dir);
        } else {
            c.current_dir(&temp_dir);
        }
        c
    };

    #[cfg(not(any(unix, windows)))]
    let mut cmd = {
        let _ = cfg;
        let mut c = Command::new(shell.unix_binary_path());
        c.arg("-c").arg(script);
        c.env_clear();
        if let Some(dir) = working_dir {
            c.current_dir(dir);
        }
        c
    };

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    cmd
}

async fn terminate_child_and_reap(child: &mut Child) {
    #[cfg(unix)]
    {
        if let Some(pgid) = child
            .id()
            .and_then(|raw| i32::try_from(raw).ok())
            .and_then(rustix::process::Pid::from_raw)
        {
            let grace_deadline = Instant::now() + SCRIPT_KILL_GRACE;
            if let Err(err) =
                rustix::process::kill_process_group(pgid, rustix::process::Signal::TERM)
            {
                tracing::debug!(pgid = pgid.as_raw_pid(), error = %err, "SIGTERM process group failed");
            }

            let wait_budget = grace_deadline.saturating_duration_since(Instant::now());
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
                                grace_deadline.saturating_duration_since(Instant::now());
                            if remaining.is_zero() {
                                break;
                            }
                            tokio::time::sleep(remaining.min(SCRIPT_PGID_POLL_INTERVAL)).await;
                        }
                    }
                }
            }

            if let Err(err) =
                rustix::process::kill_process_group(pgid, rustix::process::Signal::KILL)
            {
                tracing::debug!(pgid = pgid.as_raw_pid(), error = %err, "SIGKILL process group failed");
            }
            if child_reaped {
                return;
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = (SCRIPT_KILL_GRACE, SCRIPT_PGID_POLL_INTERVAL);
    }

    if let Err(err) = child.kill().await {
        tracing::debug!(error = %err, "child kill fallback on script teardown");
    }
    if let Err(err) = child.wait().await {
        tracing::debug!(error = %err, "child reap wait on script teardown");
    }
}

async fn drain_redacted_pipe<R: AsyncRead + Unpin>(pipe: Option<R>) -> CapturedStream {
    let Some(mut reader) = pipe else {
        return CapturedStream {
            text: String::new(),
            truncated: false,
        };
    };

    let mut redactor = InStreamRedactor::new();
    let mut read_buf = vec![0u8; PIPE_READ_CHUNK_BYTES];
    let mut captured: Vec<u8> = Vec::new();
    let mut truncated = false;

    loop {
        match reader.read(&mut read_buf).await {
            Ok(0) => break,
            Ok(n) => {
                if truncated {
                    // Continue draining remaining bytes so the child process never blocks on a full pipe.
                    continue;
                }
                let scrubbed = redactor.redact_chunk(&read_buf[..n]);
                append_bounded(&mut captured, &scrubbed, &mut truncated);
            }
            Err(err) => {
                tracing::debug!(error = %err, "script pipe read error");
                break;
            }
        }
    }

    // Fail-closed: only flush `redactor.finish()` when not truncated so a partial secret straddling
    // the 256 KiB boundary cannot leak from `redactor.tail`.
    if !truncated {
        let tail = redactor.finish();
        append_bounded(&mut captured, &tail, &mut truncated);
    }

    let mut text = String::from_utf8_lossy(&captured).into_owned();
    if text.len() > MAX_SCRIPT_STREAM_BYTES {
        truncate_utf8_in_place(&mut text, MAX_SCRIPT_STREAM_BYTES);
        truncated = true;
    }
    CapturedStream { text, truncated }
}

fn append_bounded(captured: &mut Vec<u8>, chunk: &[u8], truncated: &mut bool) {
    if chunk.is_empty() || *truncated {
        return;
    }
    let remaining = MAX_SCRIPT_STREAM_BYTES.saturating_sub(captured.len());
    if chunk.len() <= remaining {
        captured.extend_from_slice(chunk);
    } else {
        captured.extend_from_slice(&chunk[..remaining]);
        *truncated = true;
    }
}

async fn await_pipe_task(task: &mut tokio::task::JoinHandle<CapturedStream>) -> CapturedStream {
    match tokio::time::timeout(SCRIPT_PIPE_DRAIN_GRACE, &mut *task).await {
        Ok(Ok(cap)) => cap,
        Ok(Err(err)) => {
            tracing::debug!(error = %err, "script pipe task join error");
            CapturedStream {
                text: String::new(),
                truncated: false,
            }
        }
        Err(_) => {
            task.abort();
            CapturedStream {
                text: String::new(),
                truncated: true,
            }
        }
    }
}

fn build_cancelled_outcome(run_id: Uuid, started_at: Instant) -> HostScriptOutcome {
    HostScriptOutcome {
        run_id,
        status: ScriptTargetStatus::Cancelled,
        exit_code: None,
        stdout: String::new(),
        stderr: String::new(),
        stdout_truncated: false,
        stderr_truncated: false,
        duration_ms: u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX),
        timed_out: false,
        cancelled: true,
    }
}

fn build_timeout_outcome(run_id: Uuid, started_at: Instant) -> HostScriptOutcome {
    HostScriptOutcome {
        run_id,
        status: ScriptTargetStatus::TimedOut,
        exit_code: None,
        stdout: String::new(),
        stderr: String::new(),
        stdout_truncated: false,
        stderr_truncated: false,
        duration_ms: u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX),
        timed_out: true,
        cancelled: false,
    }
}

/// Ensures heavily JSON-escaped script output never exceeds `MAX_TUNNEL_FRAME_BYTES`.
fn enforce_frame_size_bound(outcome: &mut HostScriptOutcome) {
    let limit = MAX_TUNNEL_FRAME_BYTES.saturating_sub(OUTCOME_FRAME_RESERVE_BYTES);
    while serde_json::to_vec(outcome).is_ok_and(|b| b.len() > limit) {
        if outcome.stdout.len() >= outcome.stderr.len() && !outcome.stdout.is_empty() {
            let next = outcome.stdout.len() / 2;
            truncate_utf8_in_place(&mut outcome.stdout, next);
            outcome.stdout_truncated = true;
        } else if !outcome.stderr.is_empty() {
            let next = outcome.stderr.len() / 2;
            truncate_utf8_in_place(&mut outcome.stderr, next);
            outcome.stderr_truncated = true;
        } else {
            break;
        }
    }
}

fn truncate_utf8_in_place(s: &mut String, max_bytes: usize) {
    if s.len() <= max_bytes {
        return;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
}
