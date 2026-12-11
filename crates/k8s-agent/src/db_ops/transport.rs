//! Shell-free DB CLI transport (`bollard` Docker exec and `.env_clear()` HostTcp subprocesses).

use std::io::ErrorKind;
use std::process::Stdio;
use std::time::Duration;

use common::{AgentResponse, DbAccessMode, ErrorCode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::backup::exec_transport::{ExecLocation, ExecSpec, spawn_streaming_exec};
use crate::config::db_ops::{
    DB_OPS_KILL_GRACE, DB_OPS_PGID_POLL_INTERVAL, DB_OPS_SAFE_LC_ALL, DB_OPS_SAFE_PATH_UNIX,
    DbOpsConfig,
};
use crate::docker_ops::truncate_utf8_bytes;
use crate::process_guard::{ChildPgidDropGuard, child_pgid};

use super::{DbExecCtx, internal_box, map_exec_err};

pub(crate) struct CapturedDbOut {
    pub(crate) stdout: String,
    pub(crate) truncated: bool,
}

/// Executes a bounded shell-free DB CLI command via `bollard` exec (Docker) or `.env_clear()` Command (HostTcp).
pub(crate) async fn run_db_command_captured(
    ctx: &DbExecCtx<'_>,
    program: &str,
    args: &[String],
    env_pairs: &[(String, Zeroizing<String>)],
    timeout: Duration,
    max_stdout_bytes: usize,
) -> Result<CapturedDbOut, Box<AgentResponse>> {
    run_db_command_captured_with_stdin(
        ctx,
        program,
        args,
        env_pairs,
        None,
        timeout,
        max_stdout_bytes,
    )
    .await
}

/// Executes a bounded shell-free DB CLI command optionally piping `stdin_bytes` via stdin (zero `argv` secret exposure).
pub(crate) async fn run_db_command_captured_with_stdin(
    ctx: &DbExecCtx<'_>,
    program: &str,
    args: &[String],
    env_pairs: &[(String, Zeroizing<String>)],
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    max_stdout_bytes: usize,
) -> Result<CapturedDbOut, Box<AgentResponse>> {
    match ctx.target.access_mode {
        DbAccessMode::DockerContainer => {
            let container = ctx.target.container_name.clone().unwrap_or_default();
            let spec = ExecSpec {
                location: ExecLocation::Docker {
                    container,
                    socket_path: Some(ctx.service.docker_sock_path.clone()),
                },
                program: program.to_owned(),
                args: args.to_vec(),
                env: env_pairs
                    .iter()
                    .map(|(k, v)| (k.clone(), v.as_str().to_owned()))
                    .collect(),
            };
            let stdin_rx = if let Some(bytes) = stdin_bytes {
                let (tx, rx) = mpsc::channel::<Zeroizing<Vec<u8>>>(1);
                let _ = tx.try_send(Zeroizing::new(bytes.to_vec()));
                drop(tx);
                Some(rx)
            } else {
                None
            };
            let mut handle =
                spawn_streaming_exec(spec, Some(&ctx.service.docker), stdin_rx, timeout)
                    .await
                    .map_err(|e| map_exec_err(ctx, e.error_code(), &e.to_string()))?;
            let mut stdout = Vec::new();
            let mut truncated = false;
            while let Some(chunk) = handle.stdout_rx.recv().await {
                let rem = max_stdout_bytes.saturating_sub(stdout.len());
                if rem == 0 {
                    truncated = true;
                    continue;
                }
                stdout.extend_from_slice(&chunk[..rem.min(chunk.len())]);
                if chunk.len() > rem {
                    truncated = true;
                }
            }
            handle
                .wait_task
                .await
                .map_err(|e| internal_box(ctx.scrub(&format!("docker exec join failed: {e}"))))?
                .map_err(|e| map_exec_err(ctx, e.error_code(), &e.to_string()))?;
            let text = ctx.scrub(&String::from_utf8_lossy(&stdout));
            Ok(CapturedDbOut {
                stdout: truncate_utf8_bytes(&text, max_stdout_bytes),
                truncated,
            })
        }
        DbAccessMode::HostTcp => {
            run_host_db_captured(
                ctx,
                program,
                args,
                env_pairs,
                stdin_bytes,
                timeout,
                max_stdout_bytes,
            )
            .await
        }
    }
}

async fn run_host_db_captured(
    ctx: &DbExecCtx<'_>,
    program: &str,
    args: &[String],
    env_pairs: &[(String, Zeroizing<String>)],
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    max_stdout_bytes: usize,
) -> Result<CapturedDbOut, Box<AgentResponse>> {
    let mut cmd = build_cleared_host_cmd(ctx.cfg, program, args, env_pairs);
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err(Box::new(AgentResponse::Error {
                code: ErrorCode::AgentUnreachable,
                message: format!("RUNTIME_UNAVAILABLE: '{program}' is not installed"),
            }));
        }
        Err(err) => {
            return Err(internal_box(
                ctx.scrub(&format!("spawning '{program}' failed: {err}")),
            ));
        }
    };
    let mut pgid_guard = ChildPgidDropGuard::new(child_pgid(&child));
    let stdin_pipe = child.stdin.take();
    let out_task = tokio::spawn(read_pipe_capped(child.stdout.take(), max_stdout_bytes));
    let err_task = tokio::spawn(read_pipe_capped(child.stderr.take(), 64 * 1024));
    let run_fut = async {
        if let (Some(bytes), Some(mut pipe)) = (stdin_bytes, stdin_pipe) {
            let _ = pipe.write_all(bytes).await;
            let _ = pipe.shutdown().await;
            drop(pipe);
        }
        child.wait().await
    };
    let status = match tokio::time::timeout(timeout, run_fut).await {
        Ok(Ok(st)) => {
            pgid_guard.disarm();
            st
        }
        Ok(Err(e)) => {
            terminate_db_child_and_reap(&mut child).await;
            pgid_guard.disarm();
            out_task.abort();
            err_task.abort();
            return Err(internal_box(
                ctx.scrub(&format!("waiting on '{program}' failed: {e}")),
            ));
        }
        Err(_) => {
            terminate_db_child_and_reap(&mut child).await;
            pgid_guard.disarm();
            out_task.abort();
            err_task.abort();
            return Err(Box::new(AgentResponse::Error {
                code: ErrorCode::UpstreamTimeout,
                message: format!("'{program}' timed out after {}s", timeout.as_secs()),
            }));
        }
    };
    let (out_bytes, truncated) = out_task.await.unwrap_or_default();
    let (err_bytes, _) = err_task.await.unwrap_or_default();
    if !status.success() {
        let err_txt = ctx.scrub(&String::from_utf8_lossy(&err_bytes));
        let detail = if err_txt.trim().is_empty() {
            ctx.scrub(&String::from_utf8_lossy(&out_bytes))
        } else {
            err_txt
        };
        return Err(Box::new(AgentResponse::Error {
            code: ErrorCode::UnprocessableEntity,
            message: format!(
                "'{program}' exited with code {}: {}",
                status.code().unwrap_or(-1),
                truncate_utf8_bytes(detail.trim(), 512)
            ),
        }));
    }
    let text = ctx.scrub(&String::from_utf8_lossy(&out_bytes));
    Ok(CapturedDbOut {
        stdout: truncate_utf8_bytes(&text, max_stdout_bytes),
        truncated,
    })
}

pub(crate) fn build_cleared_host_cmd(
    cfg: &DbOpsConfig,
    program: &str,
    args: &[String],
    env_pairs: &[(String, Zeroizing<String>)],
) -> Command {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .env_clear()
        .env("LC_ALL", DB_OPS_SAFE_LC_ALL)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    {
        let _ = cfg;
        cmd.process_group(0);
        cmd.env("PATH", DB_OPS_SAFE_PATH_UNIX);
    }
    #[cfg(windows)]
    {
        let _ = DB_OPS_SAFE_PATH_UNIX;
        cmd.env("SYSTEMROOT", &cfg.windows_system_root);
        let td = std::env::temp_dir();
        cmd.env("TEMP", &td);
        cmd.env("TMP", &td);
    }
    for (k, v) in env_pairs {
        cmd.env(k, v.as_str());
    }
    cmd
}

pub(crate) async fn terminate_db_child_and_reap(child: &mut Child) {
    #[cfg(unix)]
    {
        if let Some(pgid) = child
            .id()
            .and_then(|raw| i32::try_from(raw).ok())
            .and_then(rustix::process::Pid::from_raw)
        {
            let deadline = std::time::Instant::now() + DB_OPS_KILL_GRACE;
            if let Err(e) = rustix::process::kill_process_group(pgid, rustix::process::Signal::TERM)
            {
                tracing::debug!(error = %e, "SIGTERM db_ops process group failed");
            }
            let wait_budget = deadline.saturating_duration_since(std::time::Instant::now());
            let reaped = matches!(
                tokio::time::timeout(wait_budget, child.wait()).await,
                Ok(Ok(_))
            );
            if reaped {
                loop {
                    match rustix::process::test_kill_process_group(pgid) {
                        Err(rustix::io::Errno::SRCH) => return,
                        Ok(()) | Err(_) => {
                            let rem = deadline.saturating_duration_since(std::time::Instant::now());
                            if rem.is_zero() {
                                break;
                            }
                            tokio::time::sleep(rem.min(DB_OPS_PGID_POLL_INTERVAL)).await;
                        }
                    }
                }
            }
            if let Err(e) = rustix::process::kill_process_group(pgid, rustix::process::Signal::KILL)
            {
                tracing::debug!(error = %e, "SIGKILL db_ops process group failed");
            }
            if reaped {
                return;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = (DB_OPS_KILL_GRACE, DB_OPS_PGID_POLL_INTERVAL);
    if let Err(e) = child.kill().await {
        tracing::debug!(error = %e, "kill timed-out db_ops child failed");
    }
    if let Err(e) = child.wait().await {
        tracing::debug!(error = %e, "reap timed-out db_ops child failed");
    }
}

async fn read_pipe_capped<R: AsyncRead + Unpin>(pipe: Option<R>, cap: usize) -> (Vec<u8>, bool) {
    let Some(mut reader) = pipe else {
        return (Vec::new(), false);
    };
    let mut buf = Vec::with_capacity(4096);
    {
        let mut limited = (&mut reader).take(cap as u64 + 1);
        if let Err(err) = limited.read_to_end(&mut buf).await {
            tracing::debug!(error = %err, "db_ops pipe read failed");
        }
    }
    let truncated = buf.len() > cap;
    if truncated {
        buf.truncate(cap);
        let mut discard = [0u8; 8192];
        while matches!(reader.read(&mut discard).await, Ok(n) if n > 0) {}
    }
    (buf, truncated)
}
