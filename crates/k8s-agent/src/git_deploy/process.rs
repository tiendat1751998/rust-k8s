//! Shell-free subprocess runner (`env_clear`, `process_group(0)`, `SIGTERM -> 3s -> SIGKILL`), dir jail, and secret scrubber.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{
    AgentResponse, DEPLOY_DIR_MODE, DeployRuntimeEnvSecret, EphemeralRegistryAuth, ErrorCode,
    InStreamRedactor, MAX_DEPLOY_BUILD_LOG_BYTES,
};
use secrecy::{ExposeSecret, SecretString};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::config::docker_compose::verify_existing_ancestors_symlink_free_labeled;
use crate::config::git_deploy::{
    GIT_DEPLOY_KILL_GRACE, GIT_DEPLOY_PIPE_DRAIN_GRACE, GIT_SAFE_LC_ALL, GIT_SAFE_PATH_UNIX,
    GitDeployConfig,
};
use crate::process_guard::{
    ChildPgidDropGuard, StreamEmitter, child_pgid, reap_child_process_group_with_grace,
    run_prepared_streaming_command,
};

const MIN_LITERAL_SECRET_LEN: usize = 4;

pub(crate) struct SubprocessOut {
    pub(crate) exit_code: i32,
    pub(crate) success: bool,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
    pub(crate) truncated: bool,
}

/// Ensures `dir` exists as a real non-symlink directory with `0700` permissions on Unix.
pub(crate) fn ensure_dir_0700_no_symlink(
    dir: &Path,
    var_name: &str,
) -> Result<(), Box<AgentResponse>> {
    verify_existing_ancestors_symlink_free_labeled(dir, var_name).map_err(|err| {
        Box::new(AgentResponse::Error {
            code: ErrorCode::Forbidden,
            message: err.to_string(),
        })
    })?;
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(Box::new(AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    message: format!("directory `{}` must be non-symlink", dir.display()),
                }));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(DEPLOY_DIR_MODE)
                    .create(dir)
                    .map_err(|e| io_err("creating deploy dir", e))?;
            }
            #[cfg(not(unix))]
            {
                let _ = DEPLOY_DIR_MODE;
                fs::create_dir_all(dir).map_err(|e| io_err("creating deploy dir", e))?;
            }
        }
        Err(err) => return Err(io_err("inspecting deploy dir", err)),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(DEPLOY_DIR_MODE))
            .map_err(|e| io_err("setting 0700 permissions on deploy dir", e))?;
    }
    Ok(())
}

/// Reads a validated regular file strictly bounded to `max_bytes` UTF-8 (TOCTOU-safe `O_NOFOLLOW` on Unix).
pub(crate) fn read_regular_file_bounded(
    path: &Path,
    max_bytes: usize,
) -> Result<String, Box<AgentResponse>> {
    #[cfg(unix)]
    let file = {
        use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};
        let fd = openat(
            CWD,
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| {
            if err == rustix::io::Errno::LOOP {
                Box::new(AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    message: "target file must not be a symlink".to_owned(),
                })
            } else {
                io_err("opening repo file", io::Error::from(err))
            }
        })?;
        let st = fstat(&fd).map_err(|e| io_err("fstat repo file", io::Error::from(e)))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(Box::new(AgentResponse::Error {
                code: ErrorCode::Forbidden,
                message: "target file must be a regular non-symlink file".to_owned(),
            }));
        }
        File::from(fd)
    };
    #[cfg(not(unix))]
    let file = {
        let meta = fs::symlink_metadata(path).map_err(|e| io_err("stat repo file", e))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(Box::new(AgentResponse::Error {
                code: ErrorCode::Forbidden,
                message: "target file must be a regular non-symlink file".to_owned(),
            }));
        }
        File::open(path).map_err(|e| io_err("opening repo file", e))?
    };
    let mut buf = Vec::new();
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| io_err("reading repo file", e))?;
    if buf.len() > max_bytes {
        return Err(Box::new(AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: format!("file exceeds {max_bytes} byte limit"),
        }));
    }
    String::from_utf8(buf).map_err(|_| {
        Box::new(AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: "file must be valid UTF-8".to_owned(),
        })
    })
}

/// Execution context shared across bounded/streaming Git-to-Deploy subprocesses.
pub(crate) struct DeployRunCtx<'a> {
    pub(crate) cfg: &'a GitDeployConfig,
    pub(crate) docker_sock_path: Option<&'a Path>,
    pub(crate) stream: Option<(&'a StreamEmitter, &'a CancellationToken)>,
}

/// Runs a shell-free command either in buffered mode (`stream == None`) or live-streaming scrubbed chunks
/// via `process_guard::run_prepared_streaming_command` (`stream == Some(...)`).
pub(crate) async fn run_command_maybe_stream(
    program: &str,
    args: &[String],
    cwd: &Path,
    extra_env: &[(String, Zeroizing<String>)],
    timeout: Duration,
    ctx: DeployRunCtx<'_>,
) -> Result<SubprocessOut, Box<AgentResponse>> {
    let Some((emitter, cancel)) = ctx.stream else {
        return run_command_bounded(
            program,
            args,
            cwd,
            extra_env,
            timeout,
            ctx.cfg,
            ctx.docker_sock_path,
        )
        .await;
    };

    let cmd =
        build_hardened_deploy_command(program, args, cwd, extra_env, ctx.cfg, ctx.docker_sock_path);
    let out = run_prepared_streaming_command(
        cmd,
        program,
        timeout,
        MAX_DEPLOY_BUILD_LOG_BYTES,
        emitter,
        cancel,
    )
    .await
    .map_err(|err| {
        let (code, message) = err.into_error_pair();
        Box::new(AgentResponse::Error { code, message })
    })?;

    out.check_abort(&format!("'{program}'"), timeout)?;

    Ok(SubprocessOut {
        exit_code: out.exit_code,
        success: out.success,
        stdout: out.captured_output,
        stderr: String::new(),
        truncated: out.captured_truncated,
    })
}

fn build_hardened_deploy_command(
    program: &str,
    args: &[String],
    cwd: &Path,
    extra_env: &[(String, Zeroizing<String>)],
    cfg: &GitDeployConfig,
    docker_sock_path: Option<&Path>,
) -> Command {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(cwd)
        .env_clear()
        .env("LC_ALL", GIT_SAFE_LC_ALL)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    #[cfg(unix)]
    {
        cmd.process_group(0);
        cmd.env("PATH", GIT_SAFE_PATH_UNIX);
        if let Some(sock) = docker_sock_path
            && !sock.as_os_str().is_empty()
        {
            cmd.env("DOCKER_HOST", format!("unix://{}", sock.display()));
        }
    }
    #[cfg(windows)]
    {
        let _ = (GIT_SAFE_PATH_UNIX, docker_sock_path);
        cmd.env("SYSTEMROOT", &cfg.windows_system_root);
        let td = std::env::temp_dir();
        cmd.env("TEMP", &td);
        cmd.env("TMP", &td);
    }
    #[cfg(not(windows))]
    let _ = cfg;

    for (k, v) in extra_env {
        cmd.env(k, v.as_str());
    }
    cmd
}

/// Runs a shell-free command with `.env_clear()`, `process_group(0)`, bounded pipes, and `SIGTERM -> 3s -> SIGKILL` reap.
pub(crate) async fn run_command_bounded(
    program: &str,
    args: &[String],
    cwd: &Path,
    extra_env: &[(String, Zeroizing<String>)],
    timeout: Duration,
    cfg: &GitDeployConfig,
    docker_sock_path: Option<&Path>,
) -> Result<SubprocessOut, Box<AgentResponse>> {
    let mut cmd =
        build_hardened_deploy_command(program, args, cwd, extra_env, cfg, docker_sock_path);

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err(Box::new(AgentResponse::Error {
                code: ErrorCode::AgentUnreachable,
                message: format!("RUNTIME_UNAVAILABLE: '{program}' binary is not installed"),
            }));
        }
        Err(err) => return Err(internal_err(format!("failed spawning '{program}': {err}"))),
    };

    let pgid = child_pgid(&child);
    let mut pgid_guard = ChildPgidDropGuard::new(pgid);
    let mut out_task = tokio::spawn(read_capped_pipe(child.stdout.take()));
    let mut err_task = tokio::spawn(read_capped_pipe(child.stderr.take()));

    let status = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(st)) => {
            pgid_guard.disarm();
            st
        }
        Ok(Err(err)) => {
            out_task.abort();
            err_task.abort();
            reap_child_process_group_with_grace(&mut child, pgid, GIT_DEPLOY_KILL_GRACE).await;
            pgid_guard.disarm();
            return Err(internal_err(format!(
                "waiting for '{program}' failed: {err}"
            )));
        }
        Err(_) => {
            reap_child_process_group_with_grace(&mut child, pgid, GIT_DEPLOY_KILL_GRACE).await;
            pgid_guard.disarm();
            let _out = await_pipe_bounded(&mut out_task).await;
            let _err = await_pipe_bounded(&mut err_task).await;
            return Err(Box::new(AgentResponse::Error {
                code: ErrorCode::UpstreamTimeout,
                message: format!("'{program}' timed out after {}s", timeout.as_secs()),
            }));
        }
    };

    let (out_bytes, out_trunc) = await_pipe_bounded(&mut out_task).await;
    let (err_bytes, err_trunc) = await_pipe_bounded(&mut err_task).await;
    Ok(SubprocessOut {
        exit_code: status.code().unwrap_or(-1),
        success: status.success(),
        stdout: String::from_utf8_lossy(&out_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&err_bytes).into_owned(),
        truncated: out_trunc || err_trunc,
    })
}

async fn read_capped_pipe<R: AsyncRead + Unpin>(pipe: Option<R>) -> (Vec<u8>, bool) {
    let Some(mut reader) = pipe else {
        return (Vec::new(), false);
    };
    let cap = MAX_DEPLOY_BUILD_LOG_BYTES;
    let mut buf = Vec::with_capacity(4096);
    {
        let mut limited = (&mut reader).take(cap as u64 + 1);
        if let Err(err) = limited.read_to_end(&mut buf).await {
            tracing::debug!(error = %err, "deploy pipe read failed");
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

async fn await_pipe_bounded(task: &mut JoinHandle<(Vec<u8>, bool)>) -> (Vec<u8>, bool) {
    match tokio::time::timeout(GIT_DEPLOY_PIPE_DRAIN_GRACE, &mut *task).await {
        Ok(Ok(res)) => res,
        Ok(Err(_)) => (Vec::new(), false),
        Err(_) => {
            task.abort();
            (Vec::new(), true)
        }
    }
}

/// Collects literal secret values (PAT, Basic Auth base64, runtime env secrets, registry secrets).
pub(crate) fn collect_deploy_secrets(
    deploy_username: Option<&str>,
    deploy_token: Option<&SecretString>,
    env_vars: &[DeployRuntimeEnvSecret],
    registries: &[EphemeralRegistryAuth],
) -> Vec<String> {
    let mut set = BTreeSet::new();
    if let Some(tok) = deploy_token {
        let raw = tok.expose_secret();
        if raw.len() >= MIN_LITERAL_SECRET_LEN {
            set.insert(raw.to_owned());
        }
        let user = deploy_username.unwrap_or("x-access-token");
        let b64 = B64.encode(format!("{user}:{raw}").as_bytes());
        if b64.len() >= MIN_LITERAL_SECRET_LEN {
            set.insert(b64);
        }
    }
    for e in env_vars {
        let v = e.value.expose_secret();
        if v.len() >= MIN_LITERAL_SECRET_LEN {
            set.insert(v.to_owned());
        }
    }
    for r in registries {
        if r.secret.len() >= MIN_LITERAL_SECRET_LEN {
            set.insert(r.secret.as_str().to_owned());
            let user = r.username.as_deref().unwrap_or("");
            let b64 = B64.encode(format!("{user}:{}", r.secret.as_str()).as_bytes());
            if b64.len() >= MIN_LITERAL_SECRET_LEN {
                set.insert(b64);
            }
        }
    }
    let mut list: Vec<String> = set.into_iter().collect();
    list.sort_by_key(|s| std::cmp::Reverse(s.len()));
    list
}

pub(crate) fn scrub_deploy_text(raw: &str, secrets: &[String]) -> String {
    let mut text = InStreamRedactor::redact_str(raw).replace('\0', "");
    for secret in secrets {
        if secret.len() >= MIN_LITERAL_SECRET_LEN && text.contains(secret.as_str()) {
            text = text.replace(secret.as_str(), "[REDACTED]");
        }
    }
    text
}

pub(crate) fn combine_logs(a: &str, b: &str) -> String {
    match (a.trim().is_empty(), b.trim().is_empty()) {
        (true, true) => String::new(),
        (false, true) => a.to_owned(),
        (true, false) => b.to_owned(),
        (false, false) => format!("{a}\n{b}"),
    }
}

pub(crate) fn io_err(ctx: &str, err: io::Error) -> Box<AgentResponse> {
    internal_err(format!("{ctx}: {err}"))
}

pub(crate) fn internal_err(msg: String) -> Box<AgentResponse> {
    Box::new(AgentResponse::Error {
        code: ErrorCode::InternalError,
        message: InStreamRedactor::redact_str(&msg),
    })
}
